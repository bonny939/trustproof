package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func scanSetup(t *testing.T, h http.HandlerFunc) (*Server, *visitor, *Target, string) {
	t.Helper()
	t.Setenv("TRUSTPROOF_ALLOW_PRIVATE", "1")
	app := httptest.NewServer(h)
	t.Cleanup(app.Close)
	st, _ := OpenStore(t.TempDir())
	s := NewServer(st, "https://app.example.com", false)
	v := &visitor{s: s}
	v.do("POST", "/signup", url.Values{"email": {"a@b.test"}, "password": {"longenoughpw"}})
	u := st.UserByEmail("a@b.test")
	tg, err := st.CreateTarget(u.ID, "Shop", app.URL, strings.TrimPrefix(app.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	st.MarkVerified(tg.ID)
	return s, v, tg, app.URL
}

func TestScanRunsInTheBackground(t *testing.T) {
	gate := make(chan struct{})
	s, v, tg, base := scanSetup(t, func(w http.ResponseWriter, r *http.Request) {
		<-gate
		w.Write([]byte(`{"note":"CANARY-ONE-AAAA"}`))
	})
	policy := fmt.Sprintf(hostedPolicy, base, "", `headers: { A: literal-credential }`, "")
	page := "/targets/" + tg.ID
	start := time.Now()
	if c := v.do("POST", page+"/scan", url.Values{"policy": {policy}}).Code; c != http.StatusSeeOther || time.Since(start) > 5*time.Second {
		t.Fatalf("starting the scan: %d after %v", c, time.Since(start))
	}
	if b := v.do("GET", page, nil).Body.String(); !strings.Contains(b, "Scan running") || !strings.Contains(b, `http-equiv="refresh"`) {
		t.Error("the page does not show that the scan is running")
	}
	if b := v.do("POST", page+"/scan", url.Values{"policy": {policy}}).Body.String(); !strings.Contains(b, "already have a scan running") {
		t.Error("a second scan started next to the first")
	}
	close(gate)
	s.jobs.Wait()
	r := s.store.ReportsOf(tg.UserID, tg.ID)
	if len(r) != 1 || r[0].Result == "running" || r[0].Result == "error" {
		t.Fatalf("got %+v", r)
	}
	if w := v.do("GET", "/reports/"+r[0].ID, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Permission test report") {
		t.Errorf("the report does not open: %d", w.Code)
	}
	if b, _ := os.ReadFile(s.store.path); strings.Contains(string(b), "literal-credential") {
		t.Error("the policy's credential was stored")
	}
}

func TestScanProblemsAreExplained(t *testing.T) {
	s, v, tg, base := scanSetup(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	page := "/targets/" + tg.ID
	if b := v.do("GET", page, nil).Body.String(); !strings.Contains(b, "base_url: "+base) || !strings.Contains(b, "CANARY-ORDER-A") {
		t.Error("the page has no starter policy for this target")
	}
	b := v.do("POST", page+"/scan", url.Values{"policy": {starterPolicy(tg)}}).Body.String()
	if !strings.Contains(b, "not finished") || !strings.Contains(b, "fields: { id: TODO }") {
		t.Error("an unfinished policy must be explained and handed back")
	}
	filled := strings.NewReplacer("TODO who gave permission for this test", "me", "id: TODO", `id: "1"`).Replace(starterPolicy(tg))
	if b := v.do("POST", page+"/scan", url.Values{"policy": {filled}}).Body.String(); !strings.Contains(b, "Replace PASTE-TOKEN") {
		t.Error("placeholder tokens were accepted")
	}
	bad := strings.ReplaceAll(filled, "PASTE-TOKEN", "${SECRET}")
	v.do("POST", page+"/scan", url.Values{"policy": {bad}})
	s.jobs.Wait()
	r := s.store.ReportsOf(tg.UserID, tg.ID)
	if len(r) != 1 || r[0].Result != "error" || !strings.Contains(r[0].Problem, "not available in hosted scans") {
		t.Fatalf("got %+v", r)
	}
	if n := s.store.d.ScanMonth[scanKey(tg.UserID, time.Now())]; n != 0 {
		t.Errorf("a scan that could not run was counted: %d", n)
	}
	if b := v.do("GET", page, nil).Body.String(); !strings.Contains(b, "could not run") {
		t.Error("the page hides the failure")
	}
}

func TestStoreSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	u, _ := st.CreateUser("a@b.test", "x")
	if _, err := st.StartScan(u.ID, "t"); err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := st.ReportsOf(u.ID, "t"); len(r) != 1 || r[0].Result != "error" {
		t.Errorf("an interrupted scan still looks like it is running: %+v", r)
	}
	if _, err := st.StartScan(u.ID, "t"); err != nil {
		t.Errorf("the interrupted scan blocks new ones: %v", err)
	}
	os.WriteFile(st.path, []byte(`{"users":`), 0o600)
	if _, err := OpenStore(dir); err == nil || !strings.Contains(err.Error(), "backups") {
		t.Errorf("a damaged file must point to the backup, got %v", err)
	}
}

// BenchmarkStoreWrite measures one save with many customers on file.
func BenchmarkStoreWrite(b *testing.B) {
	st, _ := OpenStore(b.TempDir())
	for i := 0; i < 2000; i++ {
		uid := id()
		st.d.Users[uid] = &User{ID: uid, Email: uid + "@b.test", PassHash: strings.Repeat("x", 90)}
		st.d.Sessions[id()+id()] = &Session{UserID: uid, CSRF: id() + id()}
		for j := 0; j < 20; j++ {
			rid := id()
			st.d.Reports[rid] = &Report{ID: rid, UserID: uid, TargetID: id(), Result: "passed", HTMLPath: "/var/lib/trustproof/reports/" + rid + "/report.html"}
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := st.flush(); err != nil {
			b.Fatal(err)
		}
	}
	fi, _ := os.Stat(st.path)
	b.ReportMetric(float64(fi.Size())/1e6, "MB")
}
