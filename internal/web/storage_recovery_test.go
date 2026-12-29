package web

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBillingWriteRetry(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser("billing@example.test", "test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if ok, err := s.ApplyPayment("first", u.ID, PlanPro, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.SetSubscription(u.ID, "original"); err != nil {
		t.Fatal(err)
	}
	before := s.UserByID(u.ID)
	original := s.path
	s.path = filepath.Join(dir, "missing", "store.json")
	if ok, err := s.ApplyPayment("second", u.ID, PlanTeam, now); err == nil || ok {
		t.Fatal("failed write acknowledged")
	}
	if err := s.SetSubscription(u.ID, ""); err == nil {
		t.Fatal("failed cancellation acknowledged")
	}
	current := s.UserByID(u.ID)
	if current.Plan != PlanPro || !current.PaidUntil.Equal(before.PaidUntil) || current.Subscription != "original" {
		t.Fatal("failed write changed account")
	}
	s.path = original
	if ok, err := s.ApplyPayment("second", u.ID, PlanTeam, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.UserByID(u.ID).Plan != PlanTeam {
		t.Fatal("retry lost after restart")
	}
	if ok, err := reopened.ApplyPayment("second", u.ID, PlanTeam, now); ok || err != nil {
		t.Fatal("duplicate payment after restart")
	}
}

func TestBackupRetention(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, "backups")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 14; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("store-2001-01-%02d.json", i)), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(dir, "000-manual.json")
	if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	s.backup([]byte("{}"))
	if b, err := os.ReadFile(other); err != nil || string(b) != "keep" {
		t.Fatal("manual backup changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "store-2001-01-01.json")); !os.IsNotExist(err) {
		t.Fatal("oldest snapshot was not pruned")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 15 {
		t.Fatal("wrong number of backups", len(files), err)
	}
}
