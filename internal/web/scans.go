package web

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/report"
)

const (
	maxScans = 3 // scans running at the same time on this server
	scanLife = 30 * time.Minute
)

// StartScan records a scan as running, counts it against the plan and refuses a
// second one while the first still runs.
func (s *Store) StartScan(uid, tid string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.d.Reports {
		if r.UserID == uid && r.Result == "running" {
			return "", errors.New("you already have a scan running. Wait for it to finish")
		}
	}
	if err := s.bumpScan(uid); err != nil {
		return "", err
	}
	r := &Report{ID: id(), UserID: uid, TargetID: tid, Source: "server-run", Result: "running", CreatedAt: time.Now().UTC()}
	s.d.Reports[r.ID] = r
	if err := s.flush(); err != nil {
		// No scan will run, so leave nothing marked as running or counted.
		delete(s.d.Reports, r.ID)
		s.d.ScanMonth[scanKey(uid, r.CreatedAt)]--
		return "", errors.New("the scan could not be saved, so it was not started or counted. Try again later")
	}
	return r.ID, nil
}

// FinishScan stores the outcome. A scan that could not run is given back.
func (s *Store) FinishScan(rid, result, problem, path string, findings int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.d.Reports[rid]
	if r == nil {
		return errors.New("no such scan")
	}
	r.Result, r.Problem, r.HTMLPath, r.Findings = result, problem, path, findings
	if result == "error" {
		if k := scanKey(r.UserID, r.CreatedAt); s.d.ScanMonth[k] > 0 {
			s.d.ScanMonth[k]--
		}
	}
	return s.flush()
}

// runScan works in the background, so a scan does not depend on the browser tab
// staying open. The policy, with its credentials, lives only in memory.
func (s *Server) runScan(rid string, t *Target, uid string, p *policy.Policy) {
	defer s.jobs.Done()
	fail := func(why string) {
		s.store.FinishScan(rid, "error", why, "", 0)
		s.store.Audit("scan.error", uid, t.Host)
	}
	// A fault in one scan must not take the whole service down.
	defer func() {
		if x := recover(); x != nil {
			fail("The scan stopped because of a fault in TrustProof. It was not counted.")
			s.store.Audit("scan.panic", uid, fmt.Sprint(x))
		}
	}()
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	ctx, cancel := context.WithTimeout(context.Background(), scanLife)
	defer cancel()
	run, err := engine.Execute(ctx, p, engine.Options{Posture: true, Recon: true})
	if errors.Is(err, context.DeadlineExceeded) {
		fail("The scan took longer than 30 minutes. Test fewer operations, or run the CLI.")
		return
	}
	if err != nil {
		fail("The scan could not run: " + err.Error())
		return
	}
	doc := report.Build(p, run, nil)
	dir := filepath.Join(s.store.ReportsDir(), rid)
	if err := report.Write(dir, doc, p, run, nil, nil); err != nil {
		fail("The report could not be written.")
		s.store.Audit("scan.write", uid, err.Error())
		return
	}
	s.store.FinishScan(rid, doc.Result, "", filepath.Join(dir, report.HTMLFile), len(doc.Findings))
	s.store.Audit("scan", uid, t.Host+" result="+doc.Result)
}
