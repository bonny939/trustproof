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
	"os"
	"time"
)

// Paystack is the billing integration. It is Kenya-supported (cards + M-Pesa)
// and Stripe-owned. Keys come from the environment, never the source:
//
//	PAYSTACK_SECRET_KEY, PAYSTACK_PUBLIC_KEY, optional PAYSTACK_CURRENCY.
type Paystack struct {
	secret, public, base, currency string
	client                         *http.Client
}

// Prices are in the currency's smallest unit (USD cents): $19 Pro, $99 Team.
// Adjust per market; set PAYSTACK_CURRENCY to match your Paystack account.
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
		base: base, currency: cur, client: &http.Client{Timeout: 20 * time.Second},
	}
}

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
	out, err := p.do(ctx, "POST", "/transaction/initialize", map[string]any{
		"email": email, "amount": amount, "currency": p.currency, "callback_url": callback,
		"metadata": map[string]any{"plan": string(plan), "email": email},
	})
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

// VerifyTransaction confirms a completed payment and returns the plan paid for.
func (p *Paystack) VerifyTransaction(ctx context.Context, ref string) (Plan, string, bool, error) {
	out, err := p.do(ctx, "GET", "/transaction/verify/"+ref, nil)
	if err != nil {
		return "", "", false, err
	}
	d, _ := out["data"].(map[string]any)
	status, _ := d["status"].(string)
	meta, _ := d["metadata"].(map[string]any)
	plan, _ := meta["plan"].(string)
	email, _ := meta["email"].(string)
	return Plan(plan), email, status == "success", nil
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

// ParseEvent pulls the event name, a unique event id (for idempotency), the
// customer email and the plan from a webhook body.
func (p *Paystack) ParseEvent(body []byte) (event, evID, email string, plan Plan) {
	var e struct {
		Event string `json:"event"`
		Data  struct {
			ID        json.Number `json:"id"`
			Reference string      `json:"reference"`
			Customer  struct {
				Email string `json:"email"`
			} `json:"customer"`
			Metadata struct {
				Plan  string `json:"plan"`
				Email string `json:"email"`
			} `json:"metadata"`
		} `json:"data"`
	}
	json.Unmarshal(body, &e)
	email = e.Data.Customer.Email
	if email == "" {
		email = e.Data.Metadata.Email
	}
	evID = e.Data.Reference
	if evID == "" {
		evID = e.Data.ID.String()
	}
	return e.Event, evID, email, Plan(e.Data.Metadata.Plan)
}
