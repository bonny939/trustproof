package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/posture"
)

func billingServer(t *testing.T, api http.HandlerFunc) (*Server, *User) {
	t.Helper()
	fake := httptest.NewServer(api)
	t.Cleanup(fake.Close)
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_test_local_fixture")
	t.Setenv("PAYSTACK_API_BASE", fake.URL)
	t.Setenv("PAYSTACK_PLAN_PRO", "PLN_pro")
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser("a@b.c", "x")
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(st, "https://app.example.com", true), u
}

func event(t *testing.T, s *Server, body string) int {
	t.Helper()
	m := hmac.New(sha512.New, []byte("sk_test_local_fixture"))
	m.Write([]byte(body))
	r := httptest.NewRequest("POST", "/billing/webhook", strings.NewReader(body))
	r.Header.Set("x-paystack-signature", hex.EncodeToString(m.Sum(nil)))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w.Code
}

func charge(ref string, amount int, currency, meta, plan string) string {
	return fmt.Sprintf(`{"event":"charge.success","data":{"reference":%q,"status":"success","amount":%d,"currency":%q,"customer":{"email":"A@b.c"},"metadata":%s,"plan":%s}}`, ref, amount, currency, meta, plan)
}

func TestPaymentMustCoverThePlan(t *testing.T) {
	s, u := billingServer(t, http.NotFound)
	plan := func() Plan { return s.store.UserByID(u.ID).Plan }
	event(t, s, charge("r1", 100, "USD", `{"plan":"team"}`, `{}`))
	event(t, s, charge("r2", 19900, "KES", `{"plan":"team"}`, `{}`))
	event(t, s, charge("r3", 4900, "USD", `{"plan":"team"}`, `{}`))
	event(t, s, charge("r4", 19900, "USD", `{"plan":"gold"}`, `{}`))
	if plan() != PlanFree {
		t.Fatalf("an underpaid or unknown plan was granted: %s", plan())
	}
	event(t, s, charge("r5", 19900, "USD", `{"plan":"team"}`, `{}`))
	if plan() != PlanTeam {
		t.Fatalf("a full payment did not grant the plan, got %s", plan())
	}
}

func TestPaidPlansEndAndRenew(t *testing.T) {
	s, u := billingServer(t, http.NotFound)
	event(t, s, charge("r1", 4900, "USD", `{"plan":"pro"}`, `{}`))
	event(t, s, charge("r1", 4900, "USD", `{"plan":"pro"}`, `{}`)) // sent twice
	got := s.store.UserByID(u.ID)
	first := got.PaidUntil
	if d := time.Until(first); d > 32*24*time.Hour {
		t.Fatalf("one payment counted twice: paid for %v", d)
	}
	if got.planAt(first.Add(24*time.Hour)) != PlanPro || got.planAt(first.AddDate(0, 0, graceDays+1)) != PlanFree {
		t.Error("the plan must survive a short delay and then end")
	}
	// A renewal carries the plan code and empty metadata.
	event(t, s, charge("r2", 4900, "USD", `""`, `{"plan_code":"PLN_pro"}`))
	if !s.store.UserByID(u.ID).PaidUntil.After(first.AddDate(0, 0, 27)) {
		t.Error("the renewal did not add a month")
	}
	// The limits follow the real plan, not the stored one.
	s.store.d.Users[u.ID].PaidUntil = time.Now().AddDate(0, -2, 0)
	if p := s.store.UserByID(u.ID).Plan; p != PlanFree {
		t.Errorf("an expired plan still shows as %s", p)
	}
	s.store.CreateTarget(u.ID, "a", "https://a.example", "a.example")
	if _, err := s.store.CreateTarget(u.ID, "b", "https://b.example", "b.example"); err == nil {
		t.Error("an expired plan still had paid limits")
	}
}

func TestSubscriptionCancel(t *testing.T) {
	s, u := billingServer(t, http.NotFound)
	event(t, s, charge("r1", 4900, "USD", `{"plan":"pro"}`, `{}`))
	event(t, s, `{"event":"subscription.create","data":{"subscription_code":"SUB_1","customer":{"email":"a@b.c"}}}`)
	if s.store.UserByID(u.ID).Subscription != "SUB_1" {
		t.Fatal("the subscription was not stored")
	}
	event(t, s, `{"event":"subscription.not_renew","data":{"subscription_code":"SUB_1","customer":{"email":"a@b.c"}}}`)
	got := s.store.UserByID(u.ID)
	if got.Subscription != "" || got.Plan != PlanPro {
		t.Errorf("after cancelling, access must last until the paid date and no longer renew: %+v", got)
	}
}

// The browser callback and the webhook describe the same payment.
func TestCallbackAndWebhookCountOnce(t *testing.T) {
	s, u := billingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/transaction/initialize" {
			var in map[string]any
			json.NewDecoder(r.Body).Decode(&in)
			if in["plan"] != "PLN_pro" || in["amount"] != float64(4900) {
				t.Errorf("checkout request: %v", in)
			}
			w.Write([]byte(`{"status":true,"data":{"authorization_url":"https://checkout.example/x","reference":"r1"}}`))
			return
		}
		w.Write([]byte(`{"status":true,"data":{"reference":"r1","status":"success","amount":4900,"currency":"USD","customer":{"email":"a@b.c"},"metadata":{"plan":"pro"}}}`))
	})
	sess, _ := s.store.NewSession(u.ID)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: sess.ID})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if l := get("/billing/checkout?plan=pro").Header().Get("Location"); l != "https://checkout.example/x" {
		t.Fatalf("checkout went to %q", l)
	}
	get("/billing/callback?reference=r1")
	event(t, s, charge("r1", 4900, "USD", `{"plan":"pro"}`, `{}`))
	got := s.store.UserByID(u.ID)
	if got.Plan != PlanPro || time.Until(got.PaidUntil) > 32*24*time.Hour {
		t.Errorf("plan %s until %s", got.Plan, got.PaidUntil)
	}
	if b := get("/billing").Body.String(); !strings.Contains(b, "Paid until") || strings.Contains(b, "KES") {
		t.Error("the billing page is wrong")
	}
}

const hostedPolicy = `
version: 1
app: a
environment: staging
authorized_by: me
target: { base_url: "%s"%s }
identities:
  - { name: al, tenant: one, role: staff, %s }
records:
  - { name: r1, type: inv, tenant: one, owner: al, canary: CANARY-ONE-AAAA, fields: { id: "1" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/inv/{id}" } }
permissions:
  - { allow: [staff], to: [view], where: own }
%s`

func TestHostedPolicyLockDown(t *testing.T) {
	const base, hdr = "https://app.example.com", `headers: { A: b }`
	for name, c := range map[string][3]string{
		"mcp":         {`, mcp_url: "http://10.0.0.5/mcp"`, hdr, ""},
		"graphql":     {`, graphql_url: "https://other.example/g"`, hdr, ""},
		"certificate": {`, client_cert: /etc/a.pem, client_key: /etc/a.key`, hdr, ""},
		"reach":       {"", hdr, "reachability:\n  - { name: x, url: \"http://169.254.169.254/latest\" }\n"},
		"token":       {"", `auth: { oauth2: { token_url: "https://other.example/t", client_id: a, client_secret: b } }`, ""},
	} {
		p, err := policy.Parse([]byte(fmt.Sprintf(hostedPolicy, base, c[0], c[1], c[2])))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if lockDown(p, "app.example.com") == nil {
			t.Errorf("%s: a policy that leaves the verified host was accepted", name)
		}
	}
	p, err := policy.Parse([]byte(fmt.Sprintf(hostedPolicy, base, "", hdr, "")))
	if err != nil {
		t.Fatal(err)
	}
	if err := lockDown(p, "app.example.com"); err != nil {
		t.Errorf("an ordinary policy was refused: %v", err)
	}
	if lockDown(p, "another.example.com") == nil {
		t.Error("a different host was accepted")
	}
}

func TestHostedScanKeepsServerSecretsAndNetwork(t *testing.T) {
	t.Setenv("PAYSTACK_SECRET_KEY", "server-secret-value")
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		var b bytes.Buffer
		r.Write(&b)
		if strings.Contains(b.String(), "server-secret-value") {
			t.Error("a server secret reached the target")
		}
	}))
	defer target.Close()
	host := strings.TrimPrefix(target.URL, "http://")

	t.Setenv("TRUSTPROOF_ALLOW_PRIVATE", "1")
	p, _ := policy.Parse([]byte(fmt.Sprintf(hostedPolicy, target.URL, "", `headers: { A: "${PAYSTACK_SECRET_KEY}" }`, "")))
	if err := lockDown(p, host); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Execute(context.Background(), p, engine.Options{Posture: true}); err == nil {
		t.Error("a hosted policy could read the server's environment")
	}

	// The same address with the guard on: nothing may connect to it.
	hits = 0
	p, _ = policy.Parse([]byte(fmt.Sprintf(hostedPolicy, target.URL, "", `headers: { A: b }`, "")))
	p.Hosted = policy.Hosted{NoEnv: true, PublicOnly: true}
	if _, err := engine.Execute(context.Background(), p, engine.Options{Posture: true, Recon: true, Rate: true}); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Errorf("want a refusal, got %v", err)
	}
	if _, err := posture.Run(context.Background(), p, true, nil); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("%d requests reached an internal address", hits)
	}
}

func TestClientIPTrustsOnlyTheLocalProxy(t *testing.T) {
	for _, c := range [][3]string{
		{"203.0.113.9:4000", "1.1.1.1", "203.0.113.9"},
		{"127.0.0.1:4000", "1.1.1.1, 198.51.100.7", "198.51.100.7"},
		{"127.0.0.1:4000", "", "127.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c[0]
		if c[1] != "" {
			r.Header.Set("X-Forwarded-For", c[1])
		}
		if got := clientIP(r); got != c[2] {
			t.Errorf("%v: got %s", c, got)
		}
	}
}

func TestAccountHygiene(t *testing.T) {
	s, u := billingServer(t, http.NotFound)
	do := func(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	s.store.d.Sessions["old"] = &Session{ID: "old", Expires: time.Now().Add(-time.Hour)}
	sess, _ := s.store.NewSession(u.ID)
	if s.store.d.Sessions["old"] != nil {
		t.Error("an expired session was kept")
	}
	ck := &http.Cookie{Name: cookieName, Value: sess.ID}
	do("POST", "/logout", "", ck)
	if s.store.Session(sess.ID) == nil {
		t.Error("another site could sign a user out")
	}
	do("POST", "/logout", "csrf="+sess.CSRF, ck)
	if s.store.Session(sess.ID) != nil {
		t.Error("signing out did not work")
	}
	last := 0
	for i := 0; i < 11; i++ {
		last = do("POST", "/signup", fmt.Sprintf("email=n%d%%40b.c&password=Long-enough-Pass-1!", i), nil).Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("sign-ups are not limited, got %d", last)
	}
	h := do("GET", "/login", "", nil).Header()
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Security-Policy") == "" || h.Get("Strict-Transport-Security") == "" {
		t.Errorf("security headers are missing: %v", h)
	}
}
