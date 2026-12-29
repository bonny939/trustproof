package web

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestPilotRemoval(t *testing.T) {
	s, v, u := pilotAccount(t)
	dir := filepath.Join(s.store.ReportsDir(), id())
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	rep := &Report{UserID: "other", TargetID: "test", HTMLPath: filepath.Join(dir, "report.html"), Result: "passed"}
	if err := os.WriteFile(rep.HTMLPath, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.store.AddReport(rep); err != nil {
		t.Fatal(err)
	}
	remove := func(confirm string) int {
		return v.do("POST", "/reports/"+rep.ID+"/delete", url.Values{"confirm": {confirm}}).Code
	}
	if remove("yes") != 404 {
		t.Fatal("wrong user")
	}
	rep.UserID = u.ID
	if remove("") != 400 {
		t.Fatal("missing confirmation")
	}
	rep.Result = "running"
	if remove("yes") != 409 {
		t.Fatal("running report")
	}
	rep.Result = "passed"
	path := rep.HTMLPath
	rep.HTMLPath = filepath.Join(s.store.dir, id(), "report.html")
	if remove("yes") != 409 {
		t.Fatal("unmanaged path")
	}
	rep.HTMLPath = path
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if remove("yes") != 303 {
		t.Fatal("owner removal")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("files remain")
	}
	reopened, err := OpenStore(s.store.dir)
	if err != nil || reopened.Report(rep.ID) != nil {
		t.Fatal("report returned after restart")
	}
}

func TestPilotRejectsLiveBilling(t *testing.T) {
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_live_example_only")
	t.Setenv("POLAR_SANDBOX", "")
	s, v, _ := pilotAccount(t)
	if s.pay.Configured() || s.polar != nil {
		t.Fatal("billing enabled")
	}
	if v.do("GET", "/billing/checkout?plan=pro", nil).Header().Get("Location") != "" {
		t.Fatal("unexpected checkout")
	}
}

func TestPilotReportSaveFailure(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.path = filepath.Join(st.dir, "missing", "store.json")
	rep := &Report{Source: "uploaded", Result: "incomplete"}
	if st.AddReport(rep) == nil || st.Report(rep.ID) != nil {
		t.Fatal("failed upload still listed")
	}
}

func TestPilotBackupRestore(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser("restore@example.test", "placeholder")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(st.dir, "backups", "store-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected an initial snapshot")
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "store.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenStore(dest)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.UserByID(u.ID); got == nil || got.Email != u.Email {
		t.Fatal("missing restored user")
	}
}

func TestPilotRegistrationRecovery(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := st.path
	st.path = filepath.Join(st.dir, "missing", "store.json")
	email := "signup@example.test"
	if _, err := st.CreateUser(email, "test"); err == nil || st.UserByEmail(email) != nil {
		t.Fatal("incomplete registration persisted")
	}
	if _, err := st.NewSession("test"); err == nil || len(st.d.Sessions) != 0 {
		t.Fatal("incomplete session persisted")
	}
	st.path = path
	if _, err := st.CreateUser(email, "test"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTPROOF_PILOT_EMAILS", "invited@example.test")
	s := NewServer(st, "https://app.example.test", true)
	v := &visitor{s: s}
	if s.ready(st.UserByEmail(email)) || v.do("POST", "/signup", url.Values{"email": {"invited@example.test"}, "password": {"example-passphrase"}}).Code != 403 {
		t.Fatal("pilot without mail failed open")
	}
}
