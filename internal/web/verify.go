package web

import (
	"context"
	"fmt"
	"github.com/bonny939/trustproof/internal/netx"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// WellKnownPath is where a target owner proves control: they publish the
// target's verify token at this path on the target host.
const WellKnownPath = "/.well-known/trustproof-verify.txt"

// VerifyOwnership fetches the well-known file on the target host and checks it
// contains the target's token. This is the gate: only an owner who can publish
// a file on the host can turn a target verified, and only verified targets may
// be scanned from the server. No redirects are followed, so the check cannot be
// bounced to another host.
func VerifyOwnership(ctx context.Context, t *Target) (bool, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if !allowPrivate() {
		tr.Proxy = nil
		tr.DialContext = netx.Dialer(true).DialContext
	}
	client := &http.Client{
		Transport:     tr,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var lastErr error
	for _, scheme := range []string{"https", "http"} {
		u := scheme + "://" + t.Host + WellKnownPath
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "TrustProof-Verify/1")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == 200 && strings.Contains(string(body), t.VerifyTok) {
			return true, nil
		}
		lastErr = fmt.Errorf("the token was not found at %s (status %d)", u, resp.StatusCode)
	}
	return false, lastErr
}

// hostOf extracts and validates the host of a base URL, and refuses targets
// that point at private or loopback addresses so the scanner cannot be aimed at
// internal infrastructure through the hosted service.
func hostOf(baseURL string, allowPrivate bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("enter a full http(s) address")
	}
	host := u.Hostname()
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".local") {
			return "", fmt.Errorf("private or local hosts are not allowed on the hosted service")
		}
		if ip := net.ParseIP(host); ip != nil && netx.Internal(ip) {
			return "", fmt.Errorf("private or loopback addresses are not allowed")
		}
	}
	return u.Host, nil
}
