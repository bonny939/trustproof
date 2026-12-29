package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/web"
)

// serve runs the hosted TrustProof application: accounts, targets with
// domain-ownership verification, signed-evidence upload (model 1), server-side
// scanning of verified targets (model 2), and Paystack billing.
//
// Paystack keys come from the environment, never the command line:
//
//	PAYSTACK_SECRET_KEY, PAYSTACK_PUBLIC_KEY, optional PAYSTACK_CURRENCY (USD),
//	PAYSTACK_PLAN_PRO and PAYSTACK_PLAN_TEAM (see DEPLOY.md).
func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":8080", "address to listen on")
	dataDir := fs.String("data", "trustproof-data", "directory for the data store and reports")
	base := fs.String("base-url", "", "public base URL for payment callbacks (e.g. https://app.example.com)")
	secure := fs.Bool("secure-cookies", false, "set the Secure flag on cookies (use behind HTTPS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	loadDotEnv(".env")
	if *base == "" {
		*base = "http://localhost" + *addr
	}
	store, err := web.OpenStore(*dataDir)
	if err != nil {
		return err
	}
	srv := web.NewServer(store, *base, *secure)
	mailer, err := web.NewMailer()
	if err != nil {
		return err
	}
	srv.UseMail(mailer)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	fmt.Fprintf(os.Stderr, "TrustProof serving on %s (data in %s)\n", *addr, *dataDir)
	fmt.Fprintln(os.Stderr, "Billing:", srv.BillingStatus())
	if _, pilot := os.LookupEnv("TRUSTPROOF_PILOT_EMAILS"); pilot {
		fmt.Fprintln(os.Stderr, "Private pilot registration requires an invited email and configured SMTP.")
	}
	if mailer != nil {
		fmt.Fprintln(os.Stderr, "Email: configured (verification and password reset are on)")
	} else {
		fmt.Fprintln(os.Stderr, "Email: not configured. Set SMTP_HOST and MAIL_FROM before you open sign-up to the public")
	}
	log.SetFlags(0)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		fmt.Fprintln(os.Stderr, "Stopping. Waiting up to 60 seconds for running scans")
		end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpSrv.Shutdown(end)
		srv.Drain(60 * time.Second)
	}()
	if err := httpSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

// loadDotEnv reads KEY=VALUE lines from an optional .env file and sets any that
// are not already in the environment. Keys stay out of source and out of the
// command line this way. Lines beginning with # are comments.
func loadDotEnv(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}
