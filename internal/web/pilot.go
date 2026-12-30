package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// An explicitly empty invitation list closes new registrations.
func pilotInvites() map[string]bool {
	raw, set := os.LookupEnv("TRUSTPROOF_PILOT_EMAILS")
	if !set {
		return nil
	}
	list := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		if email := cleanEmail(strings.TrimSpace(entry)); email != "" {
			list[email] = true
		}
	}
	return list
}

type polarSandbox struct {
	token, base string
	key         []byte
	products    map[Plan]string
	client      *http.Client
}

func loadPolarSandbox(pay *Paystack) *polarSandbox {
	if pay.Configured() || os.Getenv("POLAR_SANDBOX") != "1" {
		return nil
	}
	token := os.Getenv("POLAR_SANDBOX_TOKEN")
	pro, team := os.Getenv("POLAR_PRODUCT_PRO"), os.Getenv("POLAR_PRODUCT_TEAM")
	raw := os.Getenv("POLAR_WEBHOOK_SECRET")
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, "whsec_"))
	if !strings.HasPrefix(raw, "whsec_") || err != nil || len(key) < 16 || token == "" || pro == "" || team == "" || pro == team {
		return nil
	}
	return &polarSandbox{token: token, base: "https://sandbox-api.polar.sh/v1", key: key, products: map[Plan]string{PlanPro: pro, PlanTeam: team}, client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (s *Server) polarRedirect(w http.ResponseWriter, r *http.Request, u *User) {
	p := s.polar
	if p == nil {
		http.NotFound(w, r)
		return
	}
	payload := map[string]any{"external_customer_id": u.ID}
	route := "/checkouts/"
	switch r.PathValue("action") {
	case "checkout":
		product := p.products[Plan(r.FormValue("plan"))]
		if product == "" || u.Plan != PlanFree || u.Subscription != "" || u.PolarID != "" {
			http.Error(w, "Check your current plan before starting checkout.", 409)
			return
		}
		payload["products"] = []string{product}
		payload["customer_email"] = u.Email
		payload["success_url"] = s.baseURL + "/billing?pending=1"
	case "manage":
		if u.PolarID == "" {
			http.Error(w, "No Polar subscription", 409)
			return
		}
		route = "/customer-sessions/"
	case "events":
		http.NotFound(w, r)
		return
	default:
		http.NotFound(w, r)
		return
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(r.Context(), "POST", p.base+route, bytes.NewReader(b))
	unavailable := func() { http.Error(w, "Polar sandbox unavailable. Return to billing to check your subscription.", 502) }
	if err != nil {
		unavailable()
		return
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		unavailable()
		return
	}
	defer res.Body.Close()
	var result struct {
		URL    string `json:"url"`
		Portal string `json:"customer_portal_url"`
	}
	if res.StatusCode/100 != 2 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result) != nil {
		unavailable()
		return
	}
	dest := result.URL
	if route == "/customer-sessions/" {
		dest = result.Portal
	}
	target, err := url.Parse(dest)
	if err != nil || target.Scheme != "https" || target.Host != "sandbox.polar.sh" || target.User != nil {
		unavailable()
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

type polarEvent struct {
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Data      struct {
		External string `json:"external_id"`
		Active   []struct {
			ID      string    `json:"id"`
			Product string    `json:"product_id"`
			Status  string    `json:"status"`
			End     time.Time `json:"current_period_end"`
			Ending  bool      `json:"cancel_at_period_end"`
		} `json:"active_subscriptions"`
	} `json:"data"`
}

func (p *polarSandbox) valid(h http.Header, b []byte) bool {
	id, ts := h.Get("webhook-id"), h.Get("webhook-timestamp")
	n, err := strconv.ParseInt(ts, 10, 64)
	now := time.Now().Unix()
	if id == "" || err != nil || n < now-300 || n > now+300 {
		return false
	}
	mac := hmac.New(sha256.New, p.key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(b)
	expected := mac.Sum(nil)
	for _, v := range strings.Fields(h.Get("webhook-signature")) {
		if raw, ok := strings.CutPrefix(v, "v1,"); ok {
			sig, e := base64.StdEncoding.DecodeString(raw)
			if e == nil && hmac.Equal(expected, sig) {
				return true
			}
		}
	}
	return false
}

// Each event is a complete snapshot. Persist its time with the entitlement
// so a delayed retry cannot undo a newer cancellation after a restart.
func (s *Server) polarEvents(w http.ResponseWriter, r *http.Request) {
	p := s.polar
	if p == nil {
		http.NotFound(w, r)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	if !p.valid(r.Header, b) {
		w.WriteHeader(401)
		return
	}
	var e polarEvent
	if json.Unmarshal(b, &e) != nil {
		w.WriteHeader(400)
		return
	}
	if e.Type != "customer.state_changed" {
		w.WriteHeader(204)
		return
	}
	if e.Timestamp.IsZero() || e.Timestamp.After(time.Now().Add(5*time.Minute)) || e.Data.Active == nil {
		w.WriteHeader(400)
		return
	}
	plan, id, end, ending := PlanFree, "", time.Time{}, false
	for _, sub := range e.Data.Active {
		if sub.Product != p.products[PlanTeam] && sub.Product != p.products[PlanPro] {
			continue
		}
		if sub.ID == "" || sub.End.IsZero() || sub.Status == "" {
			w.WriteHeader(400)
			return
		}
		if sub.Status != "active" || !sub.End.After(time.Now()) {
			continue
		}
		if plan == PlanTeam {
			continue
		}
		plan = PlanPro
		if sub.Product == p.products[PlanTeam] {
			plan = PlanTeam
		}
		id, end, ending = sub.ID, sub.End, sub.Ending
	}
	st := s.store
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.d.Users[e.Data.External]
	if u == nil || !e.Timestamp.After(u.PolarUpdated) {
		w.WriteHeader(204)
		return
	}
	if u.Subscription != "" || (u.PolarID == "" && u.planAt(time.Now()) != PlanFree) {
		w.WriteHeader(409)
		return
	}
	previous := *u
	u.Plan, u.PolarID, u.PaidUntil, u.PolarEnding, u.PolarUpdated = plan, id, end, ending, e.Timestamp
	if err := st.flush(); err != nil {
		*u = previous
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(204)
}

// BillingStatus describes the effective configuration without printing credentials.
func (s *Server) BillingStatus() string {
	switch {
	case s.polar != nil:
		return "Polar sandbox"
	case s.pay.Configured() && s.pay.testMode():
		return "Paystack test"
	case s.pay.Configured():
		return "Paystack"
	default:
		return "disabled"
	}
}
