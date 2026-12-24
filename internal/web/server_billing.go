package web

import (
	"context"
	"io"
	"net/http"
	"time"
)

func (s *Server) billing(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": s.pay.Configured(),
		"Limits": limitsView()})
}

func (s *Server) checkout(w http.ResponseWriter, r *http.Request, u *User) {
	plan := Plan(r.URL.Query().Get("plan"))
	if plan != PlanPro && plan != PlanTeam {
		http.Error(w, "unknown plan", 400)
		return
	}
	if !s.pay.Configured() {
		s.render(w, r, billingPage, map[string]any{"User": u, "Paystack": false, "Limits": limitsView(),
			"Error": "Billing is not configured on this server yet (no Paystack keys set)."})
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
	plan, email, ok, err := s.pay.VerifyTransaction(ctx, ref)
	if err == nil && ok && email == u.Email && (plan == PlanPro || plan == PlanTeam) {
		if !s.store.SeenEvent("ref:" + ref) {
			s.store.SetPlan(u.ID, plan)
			s.store.Audit("plan.change", u.ID, "via callback -> "+string(plan))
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
	event, evID, email, plan := s.pay.ParseEvent(body)
	// Idempotency: a replayed or duplicated event (Paystack may resend) must not
	// upgrade twice. The signature was already verified above.
	if s.store.SeenEvent(evID) {
		w.WriteHeader(http.StatusOK)
		return
	}
	if (event == "charge.success" || event == "subscription.create") && email != "" &&
		(plan == PlanPro || plan == PlanTeam) {
		if u := s.store.UserByEmail(email); u != nil {
			s.store.SetPlan(u.ID, plan)
			s.store.Audit("plan.change", u.ID, "via webhook "+event+" -> "+string(plan))
		}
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
