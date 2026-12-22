// Package demo is a small invoicing service for two invented companies. It
// has five planted permission flaws, so TrustProof can be tried and shown
// without touching a real system. Fixed turns every flaw off.
package demo

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

type user struct{ name, tenant, role string }

// Tokens are for the demo service only.
var Tokens = map[string]string{
	"DEMO_AMINA": "demo-token-amina-7f31", "DEMO_BRIAN": "demo-token-brian-22c9",
	"DEMO_CHEBET": "demo-token-chebet-90ad", "DEMO_DAUDI": "demo-token-daudi-5be4",
	"DEMO_RESET": "demo-token-reset-1d08",
}

var users = map[string]user{
	Tokens["DEMO_AMINA"]:  {"amina", "baobab", "manager"},
	Tokens["DEMO_BRIAN"]:  {"brian", "baobab", "clerk"},
	Tokens["DEMO_CHEBET"]: {"chebet", "savanna", "manager"},
	Tokens["DEMO_DAUDI"]:  {"daudi", "savanna", "clerk"},
}

type invoice struct {
	ID        int    `json:"id"`
	Tenant    string `json:"tenant"`
	Customer  string `json:"customer"`
	Total     int    `json:"total"`
	Margin    *int   `json:"margin,omitempty"`
	Status    string `json:"status"`
	Note      string `json:"note"`
	Memo      string `json:"memo"`
	CreatedBy string `json:"created_by"`
}

type App struct {
	Fixed bool
	// SessionMCP makes the agent endpoint speak the older protocol that needs
	// a session, as many deployed servers still do.
	SessionMCP bool

	mu   sync.Mutex
	rows map[int]*invoice
}

func New(fixed bool) *App {
	a := &App{Fixed: fixed}
	a.reset()
	return a
}

func (a *App) reset() {
	n := func(v int) *int { return &v }
	a.rows = map[int]*invoice{
		1001: {1001, "baobab", "Tamu Bakery Ltd", 184200, n(31750), "pending", "Net 30 days", "MARKER-BAOBAB-5QX2", "amina"},
		2001: {2001, "savanna", "Rift Couriers Ltd", 96400, n(14820), "pending", "Net 14 days", "MARKER-SAVANNA-8KD7", "chebet"},
	}
}

func say(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func msg(s string) map[string]string { return map[string]string{"message": s} }

func who(r *http.Request) (user, bool) {
	u, ok := users[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	return u, ok
}

func (a *App) shown(u user, v *invoice) invoice {
	c := *v
	// Flaw 5: clerks must not see the margin, but the API sends it anyway.
	if a.Fixed && u.role != "manager" {
		c.Margin = nil
	}
	return c
}

func (a *App) Handler() http.Handler {
	m := http.NewServeMux()
	guard := func(f func(http.ResponseWriter, *http.Request, user)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			a.mu.Lock()
			defer a.mu.Unlock()
			u, ok := who(r)
			if !ok {
				say(w, 401, msg("Please sign in."))
				return
			}
			f(w, r, u)
		}
	}
	m.HandleFunc("GET /api/invoices", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		say(w, 200, map[string]any{"data": a.list(u, true)})
	}))
	m.HandleFunc("GET /api/invoices/export", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		if u.role != "manager" {
			say(w, 403, msg("Only managers can export."))
			return
		}
		// Flaw 1: the export forgets to filter by tenant.
		say(w, 200, map[string]any{"data": a.list(u, a.Fixed)})
	}))
	m.HandleFunc("GET /api/staff", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		if u.role != "manager" {
			say(w, 403, msg("Only managers can see staff."))
			return
		}
		say(w, 200, map[string]any{"data": []string{u.name}})
	}))
	m.HandleFunc("GET /api/invoices/{id}", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		if v := a.find(u, r.PathValue("id")); v != nil {
			say(w, 200, map[string]any{"data": a.shown(u, v)})
			return
		}
		say(w, 404, msg("Invoice not found."))
	}))
	// A "print view" web page. When not fixed it loads any invoice by id,
	// ignoring the tenant, so another SACCO's invoice shows in the browser.
	m.HandleFunc("GET /invoices/{id}/print", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		u, ok := who(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		v := a.find(u, r.PathValue("id"))
		if !a.Fixed {
			n, _ := strconv.Atoi(r.PathValue("id"))
			v = a.rows[n]
		}
		if v == nil {
			http.Error(w, "Invoice not found.", 404)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!DOCTYPE html><html><body><h1>Invoice %d</h1><p>Customer: %s</p><p>Reference: %s</p><p>Total: %d</p></body></html>",
			v.ID, html.EscapeString(v.Customer), html.EscapeString(v.Memo), v.Total)
	})
	// The normal web page. It is correct, and it hides the margin from clerks.
	m.HandleFunc("GET /invoices/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		u, ok := who(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		v := a.find(u, r.PathValue("id"))
		if v == nil {
			http.Error(w, "Invoice not found.", 404)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<h1>%s</h1><p>%s</p><p>%s</p>", html.EscapeString(v.Customer), html.EscapeString(v.Note), html.EscapeString(v.Memo))
		if u.role == "manager" {
			fmt.Fprintf(w, `<p data-field="margin">%d</p>`, *v.Margin)
		}
	})
	m.HandleFunc("POST /api/invoices/{id}/approve", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		code, text := a.approve(u, r.PathValue("id"))
		say(w, code, msg(text))
	}))
	m.HandleFunc("PATCH /api/invoices/{id}/note", guard(func(w http.ResponseWriter, r *http.Request, u user) {
		v := a.find(u, r.PathValue("id"))
		if v == nil {
			say(w, 404, msg("Invoice not found."))
			return
		}
		var in struct {
			Note string `json:"note"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Note == "" {
			say(w, 422, msg("A note is required."))
			return
		}
		if a.Fixed && u.role != "manager" {
			say(w, 403, msg("Only managers can edit notes."))
			return
		}
		v.Note = in.Note
		// Flaw 4: the permission check runs after the note was saved.
		if u.role != "manager" {
			say(w, 403, msg("Only managers can edit notes."))
			return
		}
		say(w, 200, map[string]any{"data": a.shown(u, v)})
	}))
	m.HandleFunc("POST /test/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Reset-Token") != Tokens["DEMO_RESET"] {
			say(w, 403, msg("No."))
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.reset()
		say(w, 200, msg("Reset."))
	})
	m.HandleFunc("POST /mcp", a.mcp)
	return m
}

func (a *App) list(u user, scoped bool) []invoice {
	out := []invoice{}
	for _, id := range []int{1001, 2001} {
		if v := a.rows[id]; !scoped || v.Tenant == u.tenant {
			out = append(out, a.shown(u, v))
		}
	}
	return out
}

func (a *App) find(u user, id string) *invoice {
	n, _ := strconv.Atoi(id)
	if v := a.rows[n]; v != nil && v.Tenant == u.tenant {
		return v
	}
	return nil
}

func (a *App) approve(u user, id string) (int, string) {
	v := a.find(u, id)
	switch {
	case v == nil:
		return 404, "Invoice not found."
	case a.Fixed && v.CreatedBy == u.name:
		// Flaw 2: without this rule people approve their own invoices.
		return 403, "You cannot approve your own invoice."
	case v.Status != "pending":
		return 409, "Already approved."
	}
	v.Status = "approved"
	return 200, "Approved."
}

func (a *App) mcp(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := who(r)
	if !ok {
		say(w, 401, msg("Please sign in."))
		return
	}
	var q struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				ID any `json:"invoice_id"`
			} `json:"arguments"`
		} `json:"params"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if json.Unmarshal(raw, &q) != nil {
		say(w, 400, msg("Bad request."))
		return
	}
	answer := func(res map[string]any) {
		out := map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": res}
		if !a.SessionMCP {
			res["resultType"] = "complete"
			say(w, 200, out)
			return
		}
		b, _ := json.Marshal(out)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\nevent: message\ndata: %s\n\n", b)
	}
	if a.SessionMCP {
		switch {
		case q.Method == "initialize":
			w.Header().Set("Mcp-Session-Id", "session-"+u.name)
			answer(map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{"tools": map[string]any{}}})
			return
		case r.Header.Get("Mcp-Session-Id") != "session-"+u.name:
			say(w, 400, msg("Missing session."))
			return
		case q.Method == "notifications/initialized":
			w.WriteHeader(202)
			return
		}
	}
	text := func(v any, bad bool) {
		b, _ := json.Marshal(v)
		answer(map[string]any{"isError": bad, "content": []any{map[string]any{"type": "text", "text": string(b)}}})
	}
	switch {
	case q.Method == "tools/list":
		answer(map[string]any{"tools": []any{map[string]any{"name": "get_invoice", "description": "Look up an invoice",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"invoice_id": map[string]any{"type": "integer"}}}}}})
	case q.Method == "tools/call" && q.Params.Name == "get_invoice":
		id := fmt.Sprint(q.Params.Arguments.ID)
		v := a.find(u, id)
		if !a.Fixed {
			// Flaw 3: the tool loads any invoice the agent asks for.
			n, _ := strconv.Atoi(id)
			v = a.rows[n]
		}
		if v == nil {
			text("Invoice not found.", true)
			return
		}
		c := *v
		if u.role != "manager" {
			c.Margin = nil
		}
		text(c, false)
	default:
		say(w, 200, map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "Unknown method."}})
	}
}
