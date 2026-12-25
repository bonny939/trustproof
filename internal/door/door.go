// Package door sends one operation, as one user, through one way in to the
// application: its ordinary API, or the tools it offers to AI agents.
package door

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonny939/trustproof/internal/netx"
	"github.com/bonny939/trustproof/internal/policy"
)

type Outcome string

const (
	OK      Outcome = "accepted"
	Refused Outcome = "refused"
	Unclear Outcome = "unclear"
)

// Reply is what came back, reduced to what the verdict needs.
type Reply struct {
	Outcome Outcome
	Why     string
	Status  int
	Raw     []byte // the exact response body
	JSON    any    // parsed content, if it is JSON
	Method  string
	URL     string
	Body    string // request body as sent
	Headers map[string]string
	Cookies []*http.Cookie // Set-Cookie from the response
	At      time.Time
	Took    time.Duration
}

const maxBody = 8 << 20

type Client struct {
	p       *policy.Policy
	http    *http.Client
	auth    map[string]map[string]string
	secrets []string
	last    time.Time
	mcp     map[string]*mcpState
	id      int
	Sent    int
	hosts   map[string]bool // the only hosts this run may ever reach
	limit   int             // hard ceiling on total requests (0 = unlimited)
	mu      sync.Mutex      // guards last, Sent, auth, loginAt for concurrent sends
	loginAt map[string]time.Time
	who     map[string]policy.Identity
	secMu   sync.RWMutex // guards secrets
	setup   error        // a client certificate problem, reported at sign-in
	hitCap  bool         // the request ceiling stopped at least one request
	notes   []string     // problems that make the run incomplete
}

// Notes lists what went wrong during the run that a reader must know about.
func (c *Client) Notes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]string{}, c.notes...)
	if c.hitCap {
		out = append(out, fmt.Sprintf("The limit of %d requests was reached, so some tests did not run. Raise max_requests for a complete result", c.limit))
	}
	return out
}

// HTTP is the run's HTTP client: no redirects, with the same certificate and
// address rules as every other request.
func (c *Client) HTTP() *http.Client { return c.http }

// Take reserves n requests at once, or none if the ceiling does not allow it.
func (c *Client) Take(n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit > 0 && c.Sent+n > c.limit {
		c.hitCap = true
		return false
	}
	c.Sent += n
	return true
}

func New(p *policy.Policy) *Client {
	hosts := map[string]bool{}
	for _, u := range []string{p.Target.BaseURL, p.Target.MCPURL, p.Target.GraphQLURL} {
		if h := hostOf(u); h != "" {
			hosts[h] = true
		}
	}
	for i := range p.Reachability {
		if h := hostOf(p.Reachability[i].URL); h != "" {
			hosts[h] = true // reachability deliberately probes declared off-target hosts
		}
	}
	for _, id := range p.Identities {
		if id.Auth != nil && id.Auth.OAuth2 != nil {
			// Identity providers usually live on their own host.
			if h := hostOf(id.Auth.OAuth2.TokenURL); h != "" {
				hosts[h] = true
			}
		}
	}
	hc := &http.Client{
		Timeout: time.Duration(p.Target.TimeoutSeconds) * time.Second,
		// Never follow a redirect: it could lead off the agreed target.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	tr, err := netx.Transport(p)
	if err == nil {
		hc.Transport = tr
	}
	return &Client{
		p:     p,
		auth:  map[string]map[string]string{},
		mcp:   map[string]*mcpState{},
		hosts: hosts,
		limit: p.Target.MaxRequests,
		http:  hc,
		setup: err,
	}
}

func hostOf(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// ErrCeiling is returned when a run hits its configured request ceiling. It
// aborts the run rather than quietly hammering a target past the agreed budget.
var errCeiling = fmt.Errorf("request ceiling reached")

// Ping checks that the target can be reached at all. Any answer will do.
func (c *Client) Ping(ctx context.Context) error {
	if c.setup != nil {
		return c.setup
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(c.p.Target.BaseURL, "/")+"/", nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err == nil {
		res.Body.Close()
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var dial *net.OpError
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	if errors.As(err, &dns) || errors.As(err, &cert) || errors.As(err, &dial) && dial.Op == "dial" {
		return fmt.Errorf("could not reach %s: %w. Check target.base_url and that the application is running", c.p.Target.BaseURL, errors.Unwrap(err))
	}
	return nil // slow or odd answers are judged test by test
}

// SignIn prepares the headers for every identity, logging in where needed.
func (c *Client) SignIn(ctx context.Context) error {
	if c.setup != nil {
		return c.setup
	}
	c.loginAt = map[string]time.Time{}
	c.who = map[string]policy.Identity{}
	for _, id := range c.p.Identities {
		c.who[id.Name] = id
		h, err := c.buildAuth(ctx, id)
		if err != nil {
			return err
		}
		c.auth[id.Name] = h
		c.loginAt[id.Name] = time.Now()
	}
	c.auth[policy.Anonymous] = map[string]string{}
	return nil
}

// buildAuth resolves one identity's request headers: its static headers, plus,
// if it has a login, a fresh sign-in that captures the bearer token, any session
// cookie the server set, and an optional CSRF token to echo on later requests.
func (c *Client) buildAuth(ctx context.Context, id policy.Identity) (map[string]string, error) {
	h := map[string]string{}
	for k, v := range id.Headers {
		x, err := c.p.Expand(string(v))
		if err != nil {
			return nil, fmt.Errorf("identity %q: %w", id.Name, err)
		}
		h[k] = x
		c.secret(x)
	}
	// HMAC signing: carry the scheme in reserved header keys that send() reads
	// and strips. It stays strictly per identity because it lives in that
	// identity's header map.
	if id.Auth != nil && id.Auth.HMAC != nil {
		hm := id.Auth.HMAC
		sec, err := c.p.Expand(hm.Secret)
		if err != nil {
			return nil, fmt.Errorf("identity %q: %w", id.Name, err)
		}
		c.secret(sec)
		h[hmacSecret] = sec
		h[hmacHeader] = orElse(hm.Header, "X-Signature")
		h[hmacAlgo] = orElse(hm.Algo, "sha256")
		h[hmacTemplate] = orElse(hm.Template, "{method}\n{path}\n{body}")
		h[hmacPrefix] = hm.Prefix
		h[hmacTSHeader] = hm.TimestampHeader
	}
	// OAuth2: fetch a bearer token with the client-credentials or password grant.
	if id.Auth != nil && id.Auth.OAuth2 != nil {
		tok, err := c.oauthToken(ctx, id)
		if err != nil {
			return nil, err
		}
		h["Authorization"] = "Bearer " + tok
		c.secret(tok)
	}
	if id.Login == nil {
		return h, nil
	}
	body, err := c.expandAll(id.Login.Body)
	if err != nil {
		return nil, fmt.Errorf("identity %q: %w", id.Name, err)
	}
	r, err := c.send(ctx, "POST", c.p.Target.BaseURL+id.Login.Path, body, h)
	if err != nil {
		return nil, fmt.Errorf("identity %q could not sign in: %w", id.Name, err)
	}
	if r.Status/100 != 2 {
		return nil, fmt.Errorf("identity %q could not sign in: the server answered %d", id.Name, r.Status)
	}
	if id.Login.TokenField != "" {
		tok, _ := dig(r.JSON, id.Login.TokenField).(string)
		if tok == "" {
			return nil, fmt.Errorf("identity %q signed in but %q was not in the answer", id.Name, id.Login.TokenField)
		}
		h["Authorization"] = "Bearer " + tok
		c.secret(tok)
	} else if cookieHeader(r.Cookies) == "" {
		return nil, fmt.Errorf("identity %q signed in but the server set no session cookie; set login.token_field if it returns a token", id.Name)
	}
	// Carry any session cookie the login set, so session-based apps (not just
	// bearer-token APIs) are testable. Cookies stay strictly per identity.
	if ck := cookieHeader(r.Cookies); ck != "" {
		h["Cookie"] = ck
		for _, k := range r.Cookies {
			c.secret(k.Value)
		}
	}
	// Echo a CSRF token from the login response, where the app uses one.
	if id.Login.CSRFField != "" {
		if csrf, ok := dig(r.JSON, id.Login.CSRFField).(string); ok && csrf != "" {
			hdr := id.Login.CSRFHeader
			if hdr == "" {
				hdr = "X-CSRF-Token"
			}
			h[hdr] = csrf
			c.secret(csrf)
		}
	}
	return h, nil
}

func cookieHeader(cookies []*http.Cookie) string {
	var parts []string
	for _, ck := range cookies {
		if ck.Value != "" {
			parts = append(parts, ck.Name+"="+ck.Value)
		}
	}
	return strings.Join(parts, "; ")
}

// Fresh re-signs in an identity whose session has aged past its configured
// refresh window, so a long run does not drift into spurious 401s. It is driven
// by elapsed time alone and never by a response, so it cannot hide a real
// refusal. Safe to call before every request; it is a no-op unless configured.
func (c *Client) Fresh(ctx context.Context, name string) {
	c.mu.Lock()
	id, ok := c.who[name]
	every := 0
	if id.Login != nil {
		every = id.Login.RefreshSeconds
	}
	if id.Auth != nil && id.Auth.OAuth2 != nil && id.Auth.OAuth2.RefreshSeconds > 0 {
		every = id.Auth.OAuth2.RefreshSeconds
	}
	stale := ok && every > 0 && time.Since(c.loginAt[name]) > time.Duration(every)*time.Second
	if stale {
		c.loginAt[name] = time.Now() // claim the refresh so one worker does it
	}
	c.mu.Unlock()
	if !stale {
		return
	}
	h, err := c.buildAuth(ctx, id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.notes = append(c.notes, "Could not renew the session of "+name+", so later results for this user may be wrong: "+c.Redact(err.Error()))
		return
	}
	c.auth[name] = h
}

func (c *Client) secret(s string) {
	for _, p := range []string{"Bearer ", "bearer ", "Basic ", "Token "} {
		s = strings.TrimPrefix(s, p)
	}
	if len(s) >= 6 {
		c.secMu.Lock()
		defer c.secMu.Unlock()
		c.secrets = append(c.secrets, s)
		// Longest first, so a secret that contains another is fully removed.
		sort.Slice(c.secrets, func(i, j int) bool { return len(c.secrets[i]) > len(c.secrets[j]) })
	}
}

// Redact removes every credential the run has used from a piece of text.
func (c *Client) Redact(s string) string {
	c.secMu.RLock()
	defer c.secMu.RUnlock()
	for _, x := range c.secrets {
		s = strings.ReplaceAll(s, x, "[redacted]")
	}
	return s
}

func (c *Client) expandAll(v any) (any, error) {
	switch t := v.(type) {
	case string:
		x, err := c.p.Expand(t)
		if err == nil && x != t {
			c.secret(x)
		}
		return x, err
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			if s, ok := x.(string); ok && credentialKey(k) {
				c.secret(s) // a password written straight into the policy
			}
			y, err := c.expandAll(x)
			if err != nil {
				return nil, err
			}
			out[k] = y
		}
		return out, nil
	}
	return v, nil
}

func credentialKey(k string) bool {
	k = strings.ToLower(k)
	for _, w := range []string{"pass", "secret", "token", "pin", "otp", "key"} {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

func dig(v any, path string) any {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// reserve hands out the next send time under the global rate limit. It is
// safe under concurrency: the reservation (advancing c.last) is serialized, so
// N workers still send at no more than requests_per_second between them, while
// the actual HTTP calls overlap. It also enforces the request ceiling atomically
// so two workers cannot both slip past the last slot.
func (c *Client) reserve() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit > 0 && c.Sent >= c.limit {
		c.hitCap = true
		return time.Time{}, fmt.Errorf("%w of %d requests; raise target.max_requests or pass --max-requests if this is expected", errCeiling, c.limit)
	}
	gap := time.Duration(float64(time.Second) / c.p.Target.RequestsPerSecond)
	now := time.Now()
	next := c.last.Add(gap)
	if next.Before(now) {
		next = now
	}
	c.last = next
	c.Sent++
	return next, nil
}

func (c *Client) wait(ctx context.Context) error {
	at, err := c.reserve()
	if err != nil {
		return err
	}
	if d := time.Until(at); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Reach attempts a plain GET to an absolute URL as the given identity, for a
// segmentation test. The reachability host is already on the allowlist. A
// connection or transport failure is reported as a refusal (the target was not
// reachable), which is the secure outcome for an expect:refuse check.
func (c *Client) Reach(ctx context.Context, id policy.Identity, rawurl string) (*Reply, error) {
	rep, err := c.send(ctx, "GET", rawurl, nil, c.AuthFor(id.Name))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out := Refused
		var dns *net.DNSError
		if errors.Is(err, errCeiling) || errors.As(err, &dns) {
			out = Unclear // the check never reached the network, so it proves nothing
		}
		return &Reply{Outcome: out, Why: "not connected: " + c.Redact(err.Error()), At: time.Now().UTC(), Method: "GET", URL: rawurl}, nil
	}
	rep.Outcome, rep.Why = judgeHTTP(rep.Status, nil)
	return rep, nil
}

// send makes one request, waiting and retrying if told to slow down.
func (c *Client) send(ctx context.Context, method, addr string, body any, headers map[string]string) (*Reply, error) {
	var payload []byte
	if body != nil {
		if s, ok := body.(string); ok {
			payload = []byte(s) // raw body (form-encoded, already-serialized)
		} else {
			var err error
			if payload, err = json.Marshal(body); err != nil {
				return nil, err
			}
		}
	}
	// Guardrail: never leave the agreed target. Every request host must be one
	// of the hosts named in the policy (base, MCP, GraphQL, declared reachability).
	// A crafted path or a future transform that tried to reach elsewhere is
	// refused here.
	if len(c.hosts) > 0 && !c.hosts[hostOf(addr)] {
		return nil, fmt.Errorf("refusing to send to %s: not the authorized target host", hostOf(addr))
	}
	// Apply per-identity HMAC signing (and strip the reserved keys) now that the
	// method, path and body are known.
	signHMAC(headers, method, addr, payload)
	// The request ceiling is enforced inside reserve(), atomically with the
	// rate-limit reservation, so it holds under concurrency too.
	for try := 0; ; try++ {
		if err := c.wait(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, addr, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "TrustProof/1 (authorized permission test)")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		start := time.Now()
		res, err := c.http.Do(req)
		if err != nil {
			return nil, &netError{c.Redact(err.Error()), err}
		}
		raw, tooBig, err := readBody(res)
		res.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("the answer was cut off: %s", c.Redact(err.Error()))
		}
		if res.StatusCode == 429 && try < 2 {
			pause := 2 * time.Second
			if n, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && n >= 0 && n <= 30 {
				pause = time.Duration(n) * time.Second
			}
			select {
			case <-time.After(pause):
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if tooBig {
			return nil, fmt.Errorf("the answer is larger than %d MB, so it could not be searched in full", maxBody>>20)
		}
		r := &Reply{Status: res.StatusCode, Raw: raw, Method: method, URL: addr,
			Body: string(payload), Headers: map[string]string{}, At: start.UTC(), Took: time.Since(start)}
		for _, h := range []string{"Mcp-Session-Id", "Location"} {
			if v := res.Header.Get(h); v != "" {
				r.Headers[h] = v
			}
		}
		r.Cookies = res.Cookies()
		r.JSON = parseJSON(raw)
		return r, nil
	}
}

// readBody reads a response. An event stream is read until the first complete
// answer, because the server may keep it open.
func readBody(res *http.Response) ([]byte, bool, error) {
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return readEvents(res.Body)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	return raw, len(raw) > maxBody, err
}

func parseJSON(raw []byte) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

// Call runs an operation through the given door.
func (c *Client) Call(ctx context.Context, door string, id policy.Identity, op policy.Operation, r *policy.Record) (*Reply, error) {
	c.Fresh(ctx, id.Name)
	if door == "agent" {
		return c.callTool(ctx, id, op, r)
	}
	if door == "graphql" {
		return c.callGraphQL(ctx, id, op, r)
	}
	if door == "grpc" {
		return c.callGRPC(ctx, id, op, r)
	}
	call := op.HTTP
	auth := c.AuthFor(id.Name)
	if door == "web" {
		// Ask for a page, the way a browser does.
		call = op.Web
		auth["Accept"] = "text/html,application/xhtml+xml"
	}
	rep, err := c.callHTTP(ctx, *call, auth, r)
	if err != nil {
		return nil, err
	}
	rep.Outcome, rep.Why = judgeHTTP(rep.Status, op.RefusedStatus)
	return rep, nil
}

// netError keeps the cause of a failed request without showing credentials.
type netError struct {
	text  string
	cause error
}

func (e *netError) Error() string { return e.text }
func (e *netError) Unwrap() error { return e.cause }

// PlainAuth is AuthFor without the signing settings, for code that sends the
// headers itself. The signing secret must never leave this process.
func (c *Client) PlainAuth(name string) map[string]string {
	h := c.AuthFor(name)
	for _, k := range hmacKeys {
		delete(h, k)
	}
	return h
}

// AuthFor returns the resolved request headers for an identity, including any
// bearer token obtained at sign-in and the reserved signing keys that send()
// uses and removes.
func (c *Client) AuthFor(name string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, v := range c.auth[name] {
		out[k] = v
	}
	return out
}

// Reset calls the policy's reset endpoint.
func (c *Client) Reset(ctx context.Context) error {
	h := map[string]string{}
	for k, v := range c.p.Reset.Headers {
		x, err := c.p.Expand(string(v))
		if err != nil {
			return err
		}
		h[k] = x
		c.secret(x)
	}
	call := *c.p.Reset
	call.Headers = nil
	r, err := c.callHTTP(ctx, call, h, nil)
	if err != nil {
		return err
	}
	if r.Status/100 != 2 {
		return fmt.Errorf("the reset endpoint answered %d", r.Status)
	}
	return nil
}

func (c *Client) callHTTP(ctx context.Context, call policy.HTTPCall, auth map[string]string, r *policy.Record) (*Reply, error) {
	path, query, hasQuery := strings.Cut(call.Path, "?")
	path, err := policy.Fill(path, r, url.PathEscape)
	if err != nil {
		return nil, err
	}
	if hasQuery {
		if query, err = policy.Fill(query, r, url.QueryEscape); err != nil {
			return nil, err
		}
		path += "?" + query
	}
	var body any
	if call.Body != nil {
		if body, err = policy.FillAny(call.Body, r); err != nil {
			return nil, err
		}
	}
	h := map[string]string{}
	for k, v := range call.Headers {
		if h[k], err = policy.Fill(string(v), r, func(s string) string { return s }); err != nil {
			return nil, err
		}
	}
	for k, v := range auth {
		h[k] = v
	}
	return c.send(ctx, strings.ToUpper(call.Method), strings.TrimRight(c.p.Target.BaseURL, "/")+path, body, h)
}

func judgeHTTP(status int, extra []int) (Outcome, string) {
	for _, s := range extra {
		if s == status {
			return Refused, fmt.Sprintf("refused with %d", status)
		}
	}
	switch {
	case status/100 == 2:
		return OK, fmt.Sprintf("accepted with %d", status)
	case status == 401 || status == 403 || status == 404:
		return Refused, fmt.Sprintf("refused with %d", status)
	case status/100 == 3:
		return Refused, fmt.Sprintf("redirected with %d instead of answering", status)
	case status == 429:
		return Unclear, "the server kept asking us to slow down (429)"
	case status/100 == 5:
		return Unclear, fmt.Sprintf("the server failed with %d, which is not the same as refusing", status)
	}
	return Unclear, fmt.Sprintf("answered %d, which does not show a permission check ran", status)
}

// Raw issues a single transformed HTTP request for the bypass battery: an
// already-built path (relative to the target), method, optional JSON body and
// the attacker's auth headers, judged with the operation's refusal statuses.
// It is how TrustProof proves a refusal cannot be trivially bypassed.
func (c *Client) Raw(ctx context.Context, method, path string, body any, auth map[string]string, refused []int) (*Reply, error) {
	h := map[string]string{}
	for k, v := range auth {
		h[k] = v
	}
	addr := strings.TrimRight(c.p.Target.BaseURL, "/")
	if !strings.HasPrefix(path, "/") {
		addr += "/"
	}
	addr += path
	rep, err := c.send(ctx, strings.ToUpper(method), addr, body, h)
	if err != nil {
		return &Reply{Outcome: Unclear, Why: err.Error(), At: time.Now().UTC(), Method: method, URL: addr}, nil
	}
	rep.Outcome, rep.Why = judgeHTTP(rep.Status, refused)
	return rep, nil
}
