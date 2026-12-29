// Package web is the hosted TrustProof application: accounts, projects, the
// domain-ownership gate, the dashboard that renders signed evidence, server-run
// scans, and Paystack billing. It keeps the zero-dependency, single-binary
// shape of the CLI: data lives in JSON files guarded by a mutex, which is fine
// for one server: with 2,000 users and 40,000 reports a save takes about 0.2
// seconds. Running more than one server needs a shared database.
package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Plan string

const (
	PlanFree Plan = "free"
	PlanPro  Plan = "pro"
	PlanTeam Plan = "team"
)

// Limits per plan: how many verified targets and server-run scans a month.
var planLimits = map[Plan]struct{ Targets, ScansPerMonth int }{
	PlanFree: {1, 5},
	PlanPro:  {10, 500},
	PlanTeam: {100, 5000},
}

type User struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	PassHash  string    `json:"pass_hash"`
	Plan      Plan      `json:"plan"`
	CreatedAt time.Time `json:"created_at"`
	// PaidUntil is when the last payment runs out; Subscription is the Paystack
	// code when the plan renews by itself.
	PaidUntil    time.Time `json:"paid_until"`
	Subscription string    `json:"subscription,omitempty"`
	// EmailVerified is set once the user opens a link we sent them.
	PolarUpdated  time.Time `json:"polar_updated,omitempty"`
	PolarID       string    `json:"polar_id,omitempty"`
	PolarEnding   bool      `json:"polar_ending,omitempty"`
	EmailVerified bool      `json:"email_verified"`
}

type Target struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	Name       string    `json:"name"`
	BaseURL    string    `json:"base_url"`
	Host       string    `json:"host"`
	VerifyTok  string    `json:"verify_token"`
	Verified   bool      `json:"verified"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type Report struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	TargetID  string    `json:"target_id"`
	Source    string    `json:"source"` // "uploaded" or "server-run"
	Result    string    `json:"result"` // also "running" and "error"
	Problem   string    `json:"problem,omitempty"`
	Findings  int       `json:"findings"`
	Signed    bool      `json:"signed"`
	Signer    string    `json:"signer,omitempty"`
	HTMLPath  string    `json:"html_path"`
	CreatedAt time.Time `json:"created_at"`
}

type Session struct {
	ID      string    `json:"id"`
	UserID  string    `json:"user_id"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

// ScanCount records server-run scans per user per month, for plan limits.
type data struct {
	Users     map[string]*User    `json:"users"`
	Targets   map[string]*Target  `json:"targets"`
	Reports   map[string]*Report  `json:"reports"`
	Sessions  map[string]*Session `json:"sessions"`
	ScanMonth map[string]int      `json:"scan_month"` // key: userID|YYYY-MM
	// Processed records the payment references already counted.
	Processed map[string]bool `json:"processed_events"`
	// Tokens holds one-time email links by hash.
	Tokens map[string]*Token `json:"tokens"`
}

type Store struct {
	mu         sync.Mutex
	dir        string
	path       string
	d          *data
	lastBackup time.Time
	auditMu    sync.Mutex
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, path: filepath.Join(dir, "store.json"),
		d: &data{Users: map[string]*User{}, Targets: map[string]*Target{}, Reports: map[string]*Report{},
			Sessions: map[string]*Session{}, ScanMonth: map[string]int{}, Processed: map[string]bool{}, Tokens: map[string]*Token{}}}
	b, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(b, s.d); err != nil {
			return nil, fmt.Errorf("%s is damaged (%w). Copy the newest file from %s over it and start again", s.path, err, filepath.Join(dir, "backups"))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.d.Processed == nil {
		s.d.Processed = map[string]bool{}
	}
	if s.d.Tokens == nil {
		s.d.Tokens = map[string]*Token{}
	}
	for _, r := range s.d.Reports {
		if r.Result == "running" { // the server stopped in the middle of it
			r.Result, r.Problem = "error", "The server restarted during this scan. Run it again."
		}
	}
	return s, nil
}

// flush writes the store atomically (temp file then rename) and keeps a daily
// backup, so a corrupted or lost store.json is recoverable.
func (s *Store) flush() error {
	b, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := writeSynced(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.backup(b)
	return nil
}

// writeSynced returns only when the bytes are on the disk, so a power cut cannot
// leave an empty file behind the rename.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// backup keeps one snapshot per day under backups/, pruned to the last 14. It
// is best-effort: a backup failure never fails the write that triggered it.
func (s *Store) backup(b []byte) {
	if time.Since(s.lastBackup) < 24*time.Hour {
		return
	}
	dir := filepath.Join(s.dir, "backups")
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	name := filepath.Join(dir, "store-"+time.Now().UTC().Format("2006-01-02")+".json")
	if os.WriteFile(name, b, 0o600) != nil {
		return
	}
	s.lastBackup = time.Now()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	// ReadDir sorts by name. Only prune our dated snapshots.
	var snapshots []string
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if _, err := time.Parse("store-2006-01-02.json", e.Name()); err == nil {
			snapshots = append(snapshots, e.Name())
		}
	}
	for len(snapshots) > 14 {
		os.Remove(filepath.Join(dir, snapshots[0]))
		snapshots = snapshots[1:]
	}
}

// ApplyPayment gives a user one month of a plan for one payment. The reference
// is recorded in the same write, so the webhook and the browser callback, or a
// webhook sent twice, can never count one payment twice.
func (s *Store) ApplyPayment(ref, uid string, p Plan, now time.Time) (bool, error) {
	if ref == "" {
		return false, errors.New("the payment has no reference")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.d.Users[uid]
	if !ok {
		return false, errors.New("no such user")
	}
	if s.d.Processed[ref] {
		return false, nil
	}
	from := now.UTC()
	if u.Plan == p && u.PaidUntil.After(from) {
		from = u.PaidUntil // paying early adds to the time already paid for
	}
	previousPlan, previousUntil := u.Plan, u.PaidUntil
	u.Plan, u.PaidUntil = p, from.AddDate(0, 1, 0)
	s.d.Processed[ref] = true
	if err := s.flush(); err != nil {
		// Let the provider retry this reference after a storage failure.
		delete(s.d.Processed, ref)
		u.Plan, u.PaidUntil = previousPlan, previousUntil
		return false, err
	}
	return true, nil
}

// SetSubscription remembers the Paystack subscription, or forgets it when code
// is empty. Access itself depends only on PaidUntil.
func (s *Store) SetSubscription(uid, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.d.Users[uid]
	if !ok {
		return errors.New("no such user")
	}
	old := u.Subscription
	u.Subscription = code
	if err := s.flush(); err != nil {
		u.Subscription = old
		return err
	}
	return nil
}

// graceDays gives a late renewal time to arrive before access stops.
const graceDays = 3

// planAt is the plan a user really has at a moment: a paid plan ends when its
// payments do.
func (u *User) planAt(now time.Time) Plan {
	if u.PolarID != "" && !now.Before(u.PaidUntil) {
		return PlanFree
	}
	if u.Plan != PlanFree && now.After(u.PaidUntil.AddDate(0, 0, graceDays)) {
		return PlanFree
	}
	return u.Plan
}

func (u *User) view() *User {
	cp := *u
	cp.Plan = u.planAt(time.Now())
	return &cp
}

// Audit appends a line to an append-only security log: who did what, when. It
// is best-effort and never blocks or fails the action it records.
func (s *Store) Audit(action, uid, detail string) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	detail = strings.ReplaceAll(detail, "\n", " ")
	fmt.Fprintf(f, "%s\t%s\t%s\t%s\n", time.Now().UTC().Format(time.RFC3339), action, uid, detail)
}

func id() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Store) ReportsDir() string { return filepath.Join(s.dir, "reports") }

// --- users ---

var ErrExists = errors.New("an account with that email already exists")

func (s *Store) CreateUser(email, passHash string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.d.Users {
		if u.Email == email {
			return nil, ErrExists
		}
	}
	u := &User{ID: id(), Email: email, PassHash: passHash, Plan: PlanFree, CreatedAt: time.Now().UTC()}
	s.d.Users[u.ID] = u
	if err := s.flush(); err != nil {
		delete(s.d.Users, u.ID)
		return nil, err
	}
	return u, nil
}

func (s *Store) UserByEmail(email string) *User {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.d.Users {
		if u.Email == email {
			return u.view()
		}
	}
	return nil
}

func (s *Store) UserByID(uid string) *User {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.d.Users[uid]; ok {
		return u.view()
	}
	return nil
}

// --- sessions ---

func (s *Store) NewSession(uid string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := &Session{ID: id() + id(), UserID: uid, CSRF: id() + id(), Expires: time.Now().UTC().Add(7 * 24 * time.Hour)}
	for k, old := range s.d.Sessions {
		if time.Now().After(old.Expires) {
			delete(s.d.Sessions, k)
		}
	}
	s.d.Sessions[sess.ID] = sess
	if err := s.flush(); err != nil {
		delete(s.d.Sessions, sess.ID)
		return nil, err
	}
	return sess, nil
}

func (s *Store) Session(sid string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.d.Sessions[sid]
	if !ok || time.Now().UTC().After(sess.Expires) {
		return nil
	}
	cp := *sess
	return &cp
}

func (s *Store) DeleteSession(sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.d.Sessions, sid)
	s.flush()
}

// --- targets ---

func (s *Store) CreateTarget(uid, name, baseURL, host string) (*Target, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.d.Targets {
		if t.UserID == uid {
			n++
		}
	}
	plan := PlanFree
	if u, ok := s.d.Users[uid]; ok {
		plan = u.planAt(time.Now())
	}
	if n >= planLimits[plan].Targets {
		return nil, errors.New("your plan's target limit is reached; upgrade to add more")
	}
	t := &Target{ID: id(), UserID: uid, Name: name, BaseURL: baseURL, Host: host,
		VerifyTok: "trustproof-verify=" + id(), CreatedAt: time.Now().UTC()}
	s.d.Targets[t.ID] = t
	return t, s.flush()
}

func (s *Store) Target(tid string) *Target {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.d.Targets[tid]; ok {
		cp := *t
		return &cp
	}
	return nil
}

func (s *Store) TargetsOf(uid string) []*Target {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Target
	for _, t := range s.d.Targets {
		if t.UserID == uid {
			cp := *t
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) MarkVerified(tid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.d.Targets[tid]
	if !ok {
		return errors.New("no such target")
	}
	t.Verified = true
	t.VerifiedAt = time.Now().UTC()
	return s.flush()
}

// --- reports ---

func (s *Store) AddReport(r *Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.ID = id()
	r.CreatedAt = time.Now().UTC()
	s.d.Reports[r.ID] = r
	if err := s.flush(); err != nil {
		delete(s.d.Reports, r.ID)
		return err
	}
	return nil
}

func (s *Store) Report(rid string) *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.d.Reports[rid]; ok {
		cp := *r
		return &cp
	}
	return nil
}

func (s *Store) ReportsOf(uid, tid string) []*Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Report
	for _, r := range s.d.Reports {
		if r.UserID == uid && (tid == "" || r.TargetID == tid) {
			cp := *r
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func scanKey(uid string, at time.Time) string { return uid + "|" + at.UTC().Format("2006-01") }

// bumpScan checks and counts a scan against the monthly limit of the plan. The
// caller holds the lock and saves.
func (s *Store) bumpScan(uid string) error {
	plan := PlanFree
	if u, ok := s.d.Users[uid]; ok {
		plan = u.planAt(time.Now())
	}
	k := scanKey(uid, time.Now())
	if s.d.ScanMonth[k] >= planLimits[plan].ScansPerMonth {
		return errors.New("your plan's monthly scan limit is reached; upgrade for more")
	}
	s.d.ScanMonth[k]++
	return nil
}
