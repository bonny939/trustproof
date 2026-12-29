package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Paystack is the billing integration. It supports Kenyan businesses
// and is owned by Stripe. Keys come from the environment, never the source:
//
//	PAYSTACK_SECRET_KEY, PAYSTACK_PUBLIC_KEY, optional PAYSTACK_CURRENCY.
//	PAYSTACK_PLAN_PRO, PAYSTACK_PLAN_TEAM: Paystack plan codes. With them a
//	checkout starts a subscription that renews by itself. Without them each
//	payment buys one month.
type Paystack struct {
	secret, public, base, currency string
	planCodes                      map[Plan]string
	client                         *http.Client
}

// Prices are in the currency's smallest unit (USD cents): $49 Pro, $199 Team.
// PAYSTACK_CURRENCY must match these amounts and your Paystack account.
var planPrice = map[Plan]int{PlanPro: 49 * 100, PlanTeam: 199 * 100}

func NewPaystack() *Paystack {
	base := os.Getenv("PAYSTACK_API_BASE")
	if base == "" {
		base = "https://api.paystack.co"
	}
	cur := os.Getenv("PAYSTACK_CURRENCY")
	if cur == "" {
		cur = "USD"
	}
	return &Paystack{
		secret: os.Getenv("PAYSTACK_SECRET_KEY"), public: os.Getenv("PAYSTACK_PUBLIC_KEY"),
		planCodes: map[Plan]string{PlanPro: os.Getenv("PAYSTACK_PLAN_PRO"), PlanTeam: os.Getenv("PAYSTACK_PLAN_TEAM")},
		base:      base, currency: cur, client: &http.Client{Timeout: 20 * time.Second},
	}
}

func (p *Paystack) testMode() bool { return strings.HasPrefix(p.secret, "sk_test_") }

func (p *Paystack) Configured() bool { return p.secret != "" }

func (p *Paystack) do(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("paystack returned a non-JSON response (status %d)", resp.StatusCode)
	}
	if ok, _ := out["status"].(bool); !ok {
		msg, _ := out["message"].(string)
		return nil, fmt.Errorf("paystack: %s", msg)
	}
	return out, nil
}

// Initialize starts a checkout and returns the URL to send the user to.
func (p *Paystack) Initialize(ctx context.Context, email string, plan Plan, callback string) (authURL, ref string, err error) {
	amount, ok := planPrice[plan]
	if !ok {
		return "", "", fmt.Errorf("no price for plan %q", plan)
	}
	req := map[string]any{
		"email": email, "amount": amount, "currency": p.currency, "callback_url": callback,
		"metadata": map[string]any{"plan": string(plan), "email": email},
	}
	if code := p.planCodes[plan]; code != "" {
		req["plan"] = code
	}
	out, err := p.do(ctx, "POST", "/transaction/initialize", req)
	if err != nil {
		return "", "", err
	}
	d, _ := out["data"].(map[string]any)
	authURL, _ = d["authorization_url"].(string)
	ref, _ = d["reference"].(string)
	if authURL == "" {
		return "", "", fmt.Errorf("paystack did not return a checkout URL")
	}
	return authURL, ref, nil
}

// Payment is what matters from a Paystack transaction.
type Payment struct {
	Ref, Email, Currency string
	Plan                 Plan
	Amount               int64
	Success              bool
	Subscription         string
}

// payment reads a transaction or event object. Paystack sends some of these
// fields as an object, an empty string or not at all, so nothing is assumed.
func (p *Paystack) payment(d map[string]any) Payment {
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	obj := func(k string) map[string]any { v, _ := d[k].(map[string]any); return v }
	out := Payment{Ref: str(d, "reference"), Currency: str(d, "currency"), Success: str(d, "status") == "success",
		Email: strings.ToLower(str(obj("customer"), "email")), Plan: Plan(str(obj("metadata"), "plan")),
		Subscription: str(d, "subscription_code")}
	if n, ok := d["amount"].(float64); ok {
		out.Amount = int64(n)
	}
	// A renewal may carry only the plan code.
	code := str(obj("plan"), "plan_code")
	for plan, c := range p.planCodes {
		if code != "" && c == code {
			out.Plan = plan
		}
	}
	return out
}

// Covers checks that the money received really pays for the plan. The plan name
// alone proves nothing: whoever starts a checkout chooses it.
func (p *Paystack) Covers(y Payment) error {
	price, ok := planPrice[y.Plan]
	switch {
	case !ok:
		return fmt.Errorf("unknown plan %q", y.Plan)
	case !y.Success:
		return fmt.Errorf("the payment did not succeed")
	case !strings.EqualFold(y.Currency, p.currency):
		return fmt.Errorf("paid in %q, expected %s", y.Currency, p.currency)
	case y.Amount < int64(price):
		return fmt.Errorf("paid %d, but %s costs %d", y.Amount, y.Plan, price)
	}
	return nil
}

// VerifyTransaction asks Paystack about a payment.
func (p *Paystack) VerifyTransaction(ctx context.Context, ref string) (Payment, error) {
	out, err := p.do(ctx, "GET", "/transaction/verify/"+url.PathEscape(ref), nil)
	if err != nil {
		return Payment{}, err
	}
	d, _ := out["data"].(map[string]any)
	return p.payment(d), nil
}

// ManageLink returns Paystack's own page for changing the card or cancelling.
func (p *Paystack) ManageLink(ctx context.Context, code string) (string, error) {
	out, err := p.do(ctx, "GET", "/subscription/"+url.PathEscape(code)+"/manage/link", nil)
	if err != nil {
		return "", err
	}
	d, _ := out["data"].(map[string]any)
	link, _ := d["link"].(string)
	if link == "" {
		return "", fmt.Errorf("paystack did not return a link")
	}
	return link, nil
}

// VerifyWebhook checks the x-paystack-signature header: HMAC-SHA512 of the raw
// body keyed with the secret key. Events with a bad or missing signature are
// rejected, so plan changes cannot be forged.
func (p *Paystack) VerifyWebhook(signature string, body []byte) bool {
	if p.secret == "" || signature == "" {
		return false
	}
	mac := hmac.New(sha512.New, []byte(p.secret))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(signature))
}

// ParseEvent reads the event name and its details from a webhook body.
func (p *Paystack) ParseEvent(body []byte) (string, Payment) {
	var e struct {
		Event string         `json:"event"`
		Data  map[string]any `json:"data"`
	}
	if json.Unmarshal(body, &e) != nil {
		return "", Payment{}
	}
	return e.Event, p.payment(e.Data)
}
