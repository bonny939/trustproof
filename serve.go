package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"trustproof/internal/web"
)

// serve runs the hosted TrustProof application: accounts, targets with
// domain-ownership verification, signed-evidence upload (model 1), server-side
// scanning of verified targets (model 2), and Paystack billing.
//
// Paystack keys come from the environment, never the command line:
//
//	PAYSTACK_SECRET_KEY, PAYSTACK_PUBLIC_KEY, optional PAYSTACK_CURRENCY (KES).
func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":8080", "address to listen on")
	dataDir := fs.String("data", "trustproof-data", "directory for the data store and reports")
	base := fs.String("base-url", "", "public base URL for payment callbacks (e.g. https://app.example.com)")
	secure := fs.Bool("secure-cookies", false, "set the Secure flag on cookies (use behind HTTPS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *base == "" {
		*base = "http://localhost" + *addr
	}
	store, err := web.OpenStore(*dataDir)
	if err != nil {
		return err
	}
	srv := web.NewServer(store, *base, *secure)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(os.Stderr, "TrustProof serving on %s (data in %s)\n", *addr, *dataDir)
	if web.NewPaystack().Configured() {
		fmt.Fprintln(os.Stderr, "Paystack billing: configured")
	} else {
		fmt.Fprintln(os.Stderr, "Paystack billing: not configured (set PAYSTACK_SECRET_KEY to enable)")
	}
	log.SetFlags(0)
	return httpSrv.ListenAndServe()
}
