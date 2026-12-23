package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Deliberately vulnerable demo API for an end-to-end Model 2 proof.
// Flaw: /api/invoices/{id} returns the record for ANY valid token, ignoring
// which tenant the caller belongs to (a classic BOLA / broken tenant isolation).
type inv struct {
	ID     int    `json:"id"`
	Tenant string `json:"tenant"`
	Canary string `json:"canary"`
	Amount int    `json:"amount"`
}

var invoices = map[int]inv{
	1001: {1001, "baobab", "MARKER-BAOBAB-5QX2", 500},
	2001: {2001, "savanna", "MARKER-SAVANNA-8KD7", 900},
}
var tokenTenant = map[string]string{"amina-token": "baobab", "chebet-token": "savanna"}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/trustproof-verify.txt", func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile(os.Getenv("TOKEN_FILE"))
		w.Write(b)
	})
	mux.HandleFunc("/api/invoices/", func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if _, ok := tokenTenant[auth]; !ok {
			w.WriteHeader(401)
			return
		}
		var id int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/api/invoices/"), "%d", &id)
		rec, ok := invoices[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		// VULNERABILITY: no check that rec.Tenant == tokenTenant[auth].
		json.NewEncoder(w).Encode(rec)
	})
	http.ListenAndServe(os.Getenv("ADDR"), mux)
}
