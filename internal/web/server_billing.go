package web

import (
	"context"
	"io"
	"net/http"
	"time"
)

func (s *Server) billing(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": s.pay.Configured(), "Polar": s.polar != nil, "TestMode": s.polar != nil || s.pay.testMode(), "Limits": limitsView(), "Pending": r.URL.Query().Get("pending") == "1" && u.Plan == PlanFree})
}

func (s *Server) manageBilling(w http.ResponseWriter, r *http.Request, u *User) {
	if u.Subscription == "" || !s.pay.Configured() {
		http.Redirect(w, r, "/billing", http.StatusSeeOther)
		return
	}
	link, err := s.pay.ManageLink(r.Context(), u.Subscription)
	if err != nil {
		s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": s.pay.Configured(), "Limits": limitsView(),
			"Error": "Could not open the subscription page: " + err.Error()})
		return
	}
	http.Redirect(w, r, link, http.StatusSeeOther)
}

// credit applies a payment to an account if it covers the plan's price.
func (s *Server) credit(u *User, y Payment, via string) error {
	if err := s.pay.Covers(y); err != nil {
		s.store.Audit("payment.rejected", u.ID, y.Ref+" via "+via+": "+err.Error())
		return nil
	}
	applied, err := s.store.ApplyPayment(y.Ref, u.ID, y.Plan, time.Now())
	if applied {
		s.store.Audit("payment", u.ID, y.Ref+" via "+via+" -> "+string(y.Plan))
	}
	return err
}

func (s *Server) checkout(w http.ResponseWriter, r *http.Request, u *User) {
	plan := Plan(r.URL.Query().Get("plan"))
	if plan != PlanPro && plan != PlanTeam {
		http.Error(w, "unknown plan", 400)
		return
	}
	if u.Subscription != "" {
		s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": true, "Limits": limitsView(),
			"Error": "You already have a subscription. Cancel it under Manage subscription first, so you are not charged twice."})
		return
	}
	if !s.pay.Configured() {
		s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": false, "Limits": limitsView(),
			"Error": "Billing is not configured on this server yet (no Paystack keys set)."})
		return
	}
	if s.invites != nil && s.pay.planCodes[plan] == "" {
		http.Error(w, "This pilot plan has no monthly test subscription configured.", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	authURL, _, err := s.pay.Initialize(ctx, u.Email, plan, s.baseURL+"/billing/callback")
	if err != nil {
		s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": true, "Limits": limitsView(),
			"Error": "Could not start checkout: " + err.Error()})
		return
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// billingCallback is where Paystack returns the user after payment. It verifies
// the transaction server-side before granting the plan; the webhook is the
// authoritative path, this is the courtesy redirect.
func (s *Server) billingCallback(w http.ResponseWriter, r *http.Request, u *User) {
	ref := r.URL.Query().Get("reference")
	if ref == "" || !s.pay.Configured() {
		http.Redirect(w, r, "/billing", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if y, err := s.pay.VerifyTransaction(ctx, ref); err == nil && y.Ref == ref && y.Email == u.Email {
		if err := s.credit(u, y, "callback"); err != nil {
			http.Error(w, "Your payment was received but could not be saved. Reload this page to try again.", 500)
			return
		}
	}
	http.Redirect(w, r, "/billing", http.StatusSeeOther)
}

// webhook receives Paystack events. The signature is verified before any plan
// change, so a forged POST cannot upgrade an account.
func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if !s.pay.VerifyWebhook(r.Header.Get("x-paystack-signature"), body) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	event, y := s.pay.ParseEvent(body)
	u := s.store.UserByEmail(y.Email)
	if u == nil {
		s.store.Audit("payment.unmatched", "", event+" "+y.Ref+" for "+y.Email)
		w.WriteHeader(http.StatusOK)
		return
	}
	err = nil
	switch event {
	case "charge.success":
		err = s.credit(u, y, "webhook")
	case "subscription.create":
		err = s.store.SetSubscription(u.ID, y.Subscription)
	case "subscription.not_renew", "subscription.disable":
		// Access runs to the end of the time already paid for, then stops.
		if y.Subscription == u.Subscription {
			err = s.store.SetSubscription(u.ID, "")
		}
		s.store.Audit("subscription.end", u.ID, event)
	}
	if err != nil {
		http.Error(w, "could not save, please retry", http.StatusInternalServerError) // Paystack sends it again
		return
	}
	w.WriteHeader(http.StatusOK)
}

type limitRow struct{ Targets, Scans int }

func limitsView() map[string]limitRow {
	return map[string]limitRow{
		"free": {planLimits[PlanFree].Targets, planLimits[PlanFree].ScansPerMonth},
		"pro":  {planLimits[PlanPro].Targets, planLimits[PlanPro].ScansPerMonth},
		"team": {planLimits[PlanTeam].Targets, planLimits[PlanTeam].ScansPerMonth},
	}
}
