package report

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
)

const (
	EvidenceFile  = "evidence.json"
	HTMLFile      = "report.html"
	PDFFile       = "report.pdf"
	SARIFFile     = "results.sarif"
	SignatureFile = "signature.json"
)

// PDFRenderer turns the written report.html into PDF bytes. It is optional;
// when nil, no PDF is produced.
type PDFRenderer func(htmlPath string) ([]byte, error)

type Signature struct {
	Algorithm string            `json:"algorithm"`
	PublicKey string            `json:"public_key"`
	SignedAt  string            `json:"signed_at"`
	Files     map[string]string `json:"files_sha256"`
	Signature string            `json:"signature"`
}

// message is the exact text that gets signed.
func (s *Signature) message() []byte {
	var names []string
	for n := range s.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "trustproof-signature-v1\n%s\n%s\n", s.PublicKey, s.SignedAt)
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", s.Files[n], n)
	}
	return []byte(b.String())
}

// Fingerprint is a short form of a public key that can be read out loud.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	h := strings.ToUpper(hex.EncodeToString(sum[:10]))
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

// Write saves all outputs. key may be nil, in which case nothing is signed.
func Write(dir string, d *Doc, p *policy.Policy, run *engine.Run, key ed25519.PrivateKey, render PDFRenderer) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ev, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	finger := ""
	if key != nil {
		finger = Fingerprint(key.Public().(ed25519.PublicKey))
	}
	page, err := HTML(d, finger)
	if err != nil {
		return err
	}
	sf, err := SARIF(d, p)
	if err != nil {
		return err
	}
	files := map[string][]byte{EvidenceFile: ev, HTMLFile: page, SARIFFile: sf}
	if run != nil {
		files[ReproduceFile] = Script(p, run, d)
		for name, png := range run.Shots {
			files["evidence/"+name] = png
		}
	}
	// Write everything to disk first, so the PDF step can load the HTML and
	// its images by their real paths.
	if err := writeFiles(dir, files); err != nil {
		return err
	}
	// JUnit is written alongside but kept out of the signed set, so it never
	// affects the signature or the hosted upload contract.
	if err := writeFiles(dir, map[string][]byte{JUnitFile: JUnit(d)}); err != nil {
		return err
	}
	if render != nil {
		pdf, err := render(filepath.Join(dir, HTMLFile))
		if err != nil {
			return fmt.Errorf("could not make the PDF: %w", err)
		}
		files[PDFFile] = pdf
		if err := writeFiles(dir, map[string][]byte{PDFFile: pdf}); err != nil {
			return err
		}
	}
	sig := &Signature{Algorithm: "Ed25519", SignedAt: time.Now().UTC().Format(time.RFC3339), Files: map[string]string{}}
	for n, b := range files {
		sum := sha256.Sum256(b)
		sig.Files[n] = hex.EncodeToString(sum[:])
	}
	sigPath := filepath.Join(dir, SignatureFile)
	if key == nil {
		if err := os.Remove(sigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	sig.PublicKey = base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	sig.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, sig.message()))
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(sigPath, append(b, '\n'), 0o644)
}

func writeFiles(dir string, files map[string][]byte) error {
	for n, b := range files {
		mode := os.FileMode(0o644)
		if n == ReproduceFile {
			mode = 0o755
		}
		dst := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks a report folder. If trusted is set, the signer must match it.
func Verify(dir string, trusted ed25519.PublicKey) (*Signature, ed25519.PublicKey, error) {
	b, err := os.ReadFile(filepath.Join(dir, SignatureFile))
	if err != nil {
		return nil, nil, err
	}
	s := &Signature{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, nil, fmt.Errorf("the signature file is damaged: %w", err)
	}
	pub, err := base64.StdEncoding.DecodeString(s.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("the signature file holds no valid public key")
	}
	raw, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || !ed25519.Verify(pub, s.message(), raw) {
		return nil, nil, errors.New("the signature is not valid")
	}
	if trusted != nil && !trusted.Equal(ed25519.PublicKey(pub)) {
		return nil, nil, fmt.Errorf("signed by a different key (%s) than the one you trust (%s)", Fingerprint(pub), Fingerprint(trusted))
	}
	covered := []string{EvidenceFile, HTMLFile, SARIFFile}
	for n := range s.Files {
		if n == ReproduceFile || n == PDFFile || strings.HasPrefix(n, "evidence/") {
			covered = append(covered, n)
		}
	}
	for _, n := range covered {
		want, ok := s.Files[n]
		if !ok {
			return nil, nil, fmt.Errorf("%s is not covered by the signature", n)
		}
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n)))
		if err != nil {
			return nil, nil, err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != want {
			return nil, nil, fmt.Errorf("%s was changed after it was signed", n)
		}
	}
	return s, pub, nil
}

// NewKey creates a signing key pair next to each other, never overwriting.
func NewKey(base string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := create(base+".key", base64.StdEncoding.EncodeToString(priv.Seed())+"\n", 0o600); err != nil {
		return nil, err
	}
	return pub, create(base+".pub", base64.StdEncoding.EncodeToString(pub)+"\n", 0o644)
}

func create(path, text string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(text)
	return err
}

func ReadKey(path string) (ed25519.PrivateKey, error) {
	b, err := readB64(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(b), nil
}

func ReadPublic(path string) (ed25519.PublicKey, error) {
	b, err := readB64(path, ed25519.PublicKeySize)
	return ed25519.PublicKey(b), err
}

func readB64(path string, size int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != size {
		return nil, fmt.Errorf("%s is not a TrustProof key file", path)
	}
	return k, nil
}

func ReadDoc(path string) (*Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := &Doc{}
	if err := json.Unmarshal(b, d); err != nil || d.Format != 1 {
		return nil, fmt.Errorf("%s is not a TrustProof evidence file", path)
	}
	return d, nil
}

// SARIF lets GitHub and similar tools show findings as code-scanning alerts.
// Each one points at the line of the policy file that names the operation.
func SARIF(d *Doc, p *policy.Policy) ([]byte, error) {
	level := map[string]string{"critical": "error", "high": "error", "medium": "warning"}
	score := map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5"}
	rules, results := []any{}, []any{}
	file := filepath.ToSlash(p.Path)
	if file == "" || filepath.IsAbs(p.Path) {
		file = "trustproof.yml"
	}
	for _, f := range d.Findings {
		rules = append(rules, map[string]any{"id": f.ID, "name": "PermissionBypass",
			"shortDescription": map[string]any{"text": f.Title}, "help": map[string]any{"text": f.Fix},
			"properties": map[string]any{"security-severity": score[f.Severity], "tags": []string{"security", "access-control"}}})
		results = append(results, map[string]any{"ruleId": f.ID, "level": level[f.Severity],
			"message":             map[string]any{"text": f.Title + ". What happened: " + f.What + ". Fix: " + f.Fix},
			"partialFingerprints": map[string]any{"trustproof/v1": f.ID},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": file}, "region": map[string]any{"startLine": lineOf(p.Source, f.Operation)}}}}})
	}
	pscore := map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
	plevel := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
	for _, f := range d.Whitebox {
		rules = append(rules, map[string]any{"id": f.ID, "name": "Whitebox/MissingAuthorization",
			"shortDescription": map[string]any{"text": f.Title}, "help": map[string]any{"text": f.Fix},
			"properties": map[string]any{"security-severity": pscore[f.Severity], "tags": []string{"security", "access-control", "whitebox"}}})
		results = append(results, map[string]any{"ruleId": f.ID, "level": plevel[f.Severity],
			"message": map[string]any{"text": f.Title + ". " + f.Detail + " Fix: " + f.Fix},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": filepath.ToSlash(f.File)}, "region": map[string]any{"startLine": f.Line}}}}})
	}
	for _, f := range d.Posture {
		rules = append(rules, map[string]any{"id": f.ID, "name": "Posture/" + f.Area,
			"shortDescription": map[string]any{"text": f.Title}, "help": map[string]any{"text": f.Fix},
			"properties": map[string]any{"security-severity": pscore[f.Severity], "tags": []string{"security", "posture", f.Area}}})
		results = append(results, map[string]any{"ruleId": f.ID, "level": plevel[f.Severity],
			"message": map[string]any{"text": f.Title + ". " + f.Detail + " Fix: " + f.Fix},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": firstNonEmpty(f.URL, p.Target.BaseURL)}}}}})
	}
	for _, r := range results {
		m := r.(map[string]any)
		if id, _ := m["ruleId"].(string); d.Waived[id] {
			m["suppressions"] = []any{map[string]any{"kind": "external", "justification": d.WaiveReasons[id]}}
		}
	}
	return json.MarshalIndent(map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "TrustProof", "version": "0.1.0", "rules": rules}},
			"results": results}}}, "", "  ")
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func lineOf(src []byte, op string) int {
	for i, l := range strings.Split(string(src), "\n") {
		if strings.Contains(l, "name:") && strings.Contains(l, op) {
			return i + 1
		}
	}
	return 1
}
