package web

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A failed save must not leave a scan marked as running, or use up the plan.
func TestStartScanSaveFailure(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser("a@example.test", HashPassword("long-enough-pass"))
	if err != nil {
		t.Fatal(err)
	}
	good := s.path
	s.path = filepath.Join(t.TempDir(), "missing", "store.json")
	_, err = s.StartScan(u.ID, "t")
	if err == nil || strings.Contains(err.Error(), "missing") {
		t.Fatalf("want an error without server paths, got %v", err)
	}
	if n := s.d.ScanMonth[scanKey(u.ID, time.Now())]; n != 0 || len(s.d.Reports) != 0 {
		t.Fatalf("counted %d scans and kept %d reports", n, len(s.d.Reports))
	}
	s.path = good
	if _, err := s.StartScan(u.ID, "t"); err != nil {
		t.Fatalf("storage is back but the scan is refused: %v", err)
	}
}
