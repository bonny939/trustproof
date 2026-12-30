package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func pilotAccount(t *testing.T) (*Server, *visitor, *User) {
	t.Helper()
	t.Setenv("TRUSTPROOF_PILOT_EMAILS", " A@B.C ")
	s, box := mailServer(t)
	v := &visitor{s: s}
	sign := func(email string) int {
		return v.do("POST", "/signup", url.Values{"email": {email}, "password": {"example-passphrase"}}).Code
	}
	if sign("unlisted@example.test") != 403 || sign("a@b.c") != 303 {
		t.Fatal("invitation handling")
	}
	if !strings.Contains(v.do("GET", "/", nil).Body.String(), "Step 1 of 3") {
		t.Fatal("missing inbox prompt")
	}
	if v.do("POST", "/confirm", url.Values{"token": {box.link(t, s, "/confirm")}}).Code != 200 {
		t.Fatal("confirmation")
	}
	if !strings.Contains(v.do("GET", "/", nil).Body.String(), "Step 2 of 3") {
		t.Fatal("missing setup prompt")
	}
	return s, v, s.store.UserByEmail("a@b.c")
}

func TestPilotPaystack(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_local_fixture" {
			t.Error("unexpected key")
		}
		switch r.URL.Path {
		case "/transaction/initialize":
			var data map[string]any
			if json.NewDecoder(r.Body).Decode(&data) != nil || data["plan"] != "PLN_team" || data["amount"] != float64(19900) || data["email"] != "a@b.c" {
				t.Error("checkout payload")
			}
			fmt.Fprint(w, `{"status":true,"data":{"authorization_url":"https://checkout.example/1","reference":"first"}}`)
		case "/transaction/verify/first":
			fmt.Fprint(w, `{"status":true,"data":{"reference":"first","status":"success","amount":19900,"currency":"USD","customer":{"email":"a@b.c"},"metadata":{"plan":"team"}}}`)
		case "/subscription/SUB_team/manage/link":
			fmt.Fprint(w, `{"status":true,"data":{"link":"https://checkout.example/manage"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_test_local_fixture")
	t.Setenv("PAYSTACK_CURRENCY", "USD")
	t.Setenv("PAYSTACK_API_BASE", api.URL)
	t.Setenv("PAYSTACK_PLAN_TEAM", "PLN_team")
	s, v, u := pilotAccount(t)
	get := func(path string) string { return v.do("GET", path, nil).Header().Get("Location") }
	if get("/billing/checkout?plan=team") != "https://checkout.example/1" {
		t.Fatal("checkout")
	}
	if get("/billing/callback?reference=first") != "/billing" {
		t.Fatal("callback")
	}
	user := func() *User { return s.store.UserByID(u.ID) }
	first := user().PaidUntil
	if user().Plan != PlanTeam {
		t.Fatal("initial plan")
	}
	send := func(raw string) {
		if event(t, s, raw) != 200 {
			t.Fatal("event failed")
		}
	}
	send(charge("first", 19900, "USD", `{"plan":"team"}`, `{}`))
	if !user().PaidUntil.Equal(first) {
		t.Fatal("duplicate credit")
	}
	send(`{"event":"subscription.create","data":{"subscription_code":"SUB_team","customer":{"email":"a@b.c"}}}`)
	if get("/billing/manage") != "https://checkout.example/manage" {
		t.Fatal("management")
	}
	send(charge("second", 19900, "USD", `{}`, `{"plan_code":"PLN_team"}`))
	renewed := user().PaidUntil
	if !renewed.After(first) {
		t.Fatal("renewal")
	}
	send(`{"event":"subscription.not_renew","data":{"subscription_code":"SUB_team","customer":{"email":"a@b.c"}}}`)
	if user().Subscription != "" || user().Plan != PlanTeam || user().planAt(renewed.AddDate(0, 0, 5)) != PlanFree {
		t.Fatal("cancellation or expiry")
	}
}

func TestPilotPolar(t *testing.T) {
	secret := []byte("simulation-secret-local-only")
	t.Setenv("PAYSTACK_SECRET_KEY", "")
	t.Setenv("POLAR_SANDBOX", "1")
	t.Setenv("POLAR_SANDBOX_TOKEN", "local-only")
	t.Setenv("POLAR_PRODUCT_PRO", "prod1")
	t.Setenv("POLAR_PRODUCT_TEAM", "prod2")
	t.Setenv("POLAR_WEBHOOK_SECRET", "whsec_"+base64.StdEncoding.EncodeToString(secret))
	s, v, u := pilotAccount(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			External string   `json:"external_customer_id"`
			Products []string `json:"products"`
			Success  string   `json:"success_url"`
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer local-only" || json.NewDecoder(r.Body).Decode(&in) != nil || in.External != u.ID {
			t.Error("customer binding")
		}
		switch r.URL.Path {
		case "/checkouts/":
			if len(in.Products) != 1 || in.Products[0] != "prod1" || !strings.HasSuffix(in.Success, "/billing?pending=1") {
				t.Error("product mapping")
			}
			fmt.Fprint(w, `{"url":"https://sandbox.polar.sh/checkout/1"}`)
		case "/customer-sessions/":
			fmt.Fprint(w, `{"customer_portal_url":"https://sandbox.polar.sh/portal"}`)
		default:
			t.Error("unknown request")
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	s.polar.base = api.URL
	if !strings.Contains(v.do("GET", "/billing", nil).Body.String(), "Try with Polar") {
		t.Fatal("missing button")
	}
	post := func(action string) string {
		return v.do("POST", "/billing/polar/"+action, url.Values{"plan": {"pro"}}).Header().Get("Location")
	}
	if post("checkout") != "https://sandbox.polar.sh/checkout/1" {
		t.Fatal("checkout")
	}
	if !strings.Contains(v.do("GET", "/billing?pending=1", nil).Body.String(), "Waiting for") || s.store.UserByID(u.ID).Plan != PlanFree {
		t.Fatal("return granted access")
	}
	now := time.Now().UTC()
	send := func(n int, end time.Time, ending, bad bool) int {
		subs := []any{}
		if !end.IsZero() {
			subs = append(subs, map[string]any{"id": "sub1", "status": "active", "product_id": "prod1", "current_period_end": end, "cancel_at_period_end": ending})
		}
		b, _ := json.Marshal(map[string]any{"type": "customer.state_changed", "timestamp": now.Add(time.Duration(n-10) * time.Second), "data": map[string]any{"external_id": u.ID, "active_subscriptions": subs}})
		req := httptest.NewRequest("POST", "/billing/polar/events", bytes.NewReader(b))
		id, ts := fmt.Sprint(n), fmt.Sprint(now.Unix())
		mac := hmac.New(sha256.New, secret)
		fmt.Fprintf(mac, "%s.%s.%s", id, ts, b)
		req.Header.Set("webhook-id", id)
		req.Header.Set("webhook-timestamp", ts)
		req.Header.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		if bad {
			req.Header.Set("webhook-signature", "invalid")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w.Code
	}
	current := func() *User { return s.store.UserByID(u.ID) }
	end := now.AddDate(0, 1, 0)
	if send(1, end, false, true) != 401 || current().Plan != PlanFree {
		t.Fatal("signature")
	}
	if send(1, end, false, false) != 204 || current().Plan != PlanPro || post("manage") != "https://sandbox.polar.sh/portal" {
		t.Fatal("activation or portal")
	}
	if post("checkout") != "" {
		t.Fatal("second checkout")
	}
	end = end.AddDate(0, 1, 0)
	if send(2, end, false, false) != 204 || !current().PaidUntil.Equal(end) {
		t.Fatal("renewal")
	}
	if send(3, end, true, false) != 204 || !current().PolarEnding || current().Plan != PlanPro || current().planAt(end) != PlanFree {
		t.Fatal("scheduled end")
	}
	if send(4, time.Time{}, false, false) != 204 || current().Plan != PlanFree {
		t.Fatal("revocation")
	}
	reopened, err := OpenStore(s.store.dir)
	if err != nil {
		t.Fatal(err)
	}
	s.store = reopened
	if send(2, end, false, false) != 204 || current().Plan != PlanFree {
		t.Fatal("delayed renewal restored revoked plan")
	}
	if !strings.Contains(v.do("GET", "/billing", nil).Body.String(), "outstanding invoice") {
		t.Fatal("missing renewal recovery instructions")
	}
	if send(5, end, false, false) != 204 || current().Plan != PlanPro {
		t.Fatal("payment recovery")
	}
	s.store.mu.Lock()
	s.store.d.Users[u.ID].PaidUntil = now.Add(-time.Minute)
	s.store.mu.Unlock()
	if v.do("POST", "/billing/polar/checkout", url.Values{"plan": {"pro"}}).Code != 409 {
		t.Fatal("duplicate checkout during renewal")
	}
	if strings.Contains(v.do("GET", "/billing", nil).Body.String(), "/billing/polar/checkout") {
		t.Fatal("checkout offered during renewal")
	}
}
