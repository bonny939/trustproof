package engine

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/posture"
)

// rateBurst is the bounded number of requests the rate probe sends. It is small
// on purpose: enough to reveal whether any throttling exists, gentle enough not
// to be a load test. The probe is opt-in (--rate-check) because it is active.
const rateBurst = 30

// runRate checks OWASP API4:2023 (Unrestricted Resource Consumption): it sends a
// small, bounded burst to one endpoint and reports whether the server throttled
// any of it (HTTP 429 or a Retry-After header). No throttling at all on a
// sensitive endpoint means an attacker can brute-force or exhaust it freely.
func (x *runner) runRate(ctx context.Context, run *Run) {
	path := x.o.RatePath
	if path == "" {
		path = x.signInPath()
	}
	if path == "" {
		path = "/"
	}
	url := strings.TrimRight(x.p.Target.BaseURL, "/") + path
	auth := x.anyAuth()
	client := x.c.HTTP()
	if !x.c.Take(rateBurst) {
		return // the request ceiling is reported with the run
	}

	var limited, ok, errs int32
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8) // cap concurrency so this stays gentle
	for i := 0; i < rateBurst; i++ {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				atomic.AddInt32(&errs, 1)
				return
			}
			for k, v := range auth {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				atomic.AddInt32(&errs, 1)
				return
			}
			resp.Body.Close()
			switch {
			case resp.StatusCode == 429 || resp.Header.Get("Retry-After") != "":
				atomic.AddInt32(&limited, 1)
			case resp.StatusCode == 404 || resp.StatusCode == 405 || resp.StatusCode >= 500:
				atomic.AddInt32(&errs, 1) // the endpoint itself never handled it
			default:
				atomic.AddInt32(&ok, 1)
			}
		}()
	}
	wg.Wait()
	if errs >= rateBurst {
		x.skipped = append(x.skipped, "rate-limit probe: "+path+" does not answer GET requests. Choose another address with --rate-path")
		return
	}
	if limited == 0 {
		run.Posture = append(run.Posture, posture.Finding{
			ID: "RATE-01", Severity: "low", Area: "resource consumption",
			Title:  "No rate limiting observed",
			Detail: fmt.Sprintf("%d rapid requests to %s were answered with no 429 and no Retry-After. An attacker can brute-force or exhaust this endpoint without being slowed.", rateBurst, path),
			Fix:    "Add per-identity and per-IP rate limiting (and a Retry-After header) to authentication and other sensitive endpoints.",
			URL:    url,
		})
		return
	}
	run.Posture = append(run.Posture, posture.Finding{
		ID: "RATE-01", Severity: "info", Area: "resource consumption",
		Title:  "Rate limiting is enforced",
		Detail: fmt.Sprintf("%d of %d rapid requests to %s were throttled (429 / Retry-After).", limited, rateBurst, path),
		URL:    url,
	})
}

// signInPath returns a login path from the policy, if any identity defines one.
func (x *runner) signInPath() string {
	for _, id := range x.p.Identities {
		if id.Login != nil && id.Login.Path != "" {
			return id.Login.Path
		}
	}
	return ""
}

// anyAuth returns the resolved auth headers of the first identity, so the probe
// hits the endpoint the way a real client would.
func (x *runner) anyAuth() map[string]string {
	for _, id := range x.p.People() {
		if a := x.c.PlainAuth(id.Name); len(a) > 0 {
			return a
		}
	}
	return map[string]string{}
}

var _ = policy.Identity{}
