// Package posture runs non-exploit security checks against the authorized
// target: transport, headers, cookies, CORS, information disclosure, and a
// small, read-only reconnaissance sweep for exposed sensitive files. It never
// sends payloads or tries to break anything; every request is a plain GET to
// the host named in the policy.
package posture

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/netx"
	"github.com/bonny939/trustproof/internal/policy"
)

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // critical, high, medium, low, info
	Area     string `json:"area"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
	Fix      string `json:"fix"`
	URL      string `json:"url,omitempty"`
}

const maxBody = 1 << 20

// insecureTLS is set only by tests, to allow self-signed certificates on a
// local test server. It is never set in normal use.
var insecureTLS bool

type scanner struct {
	p    *policy.Policy
	base *url.URL
	http *http.Client
	tls  *tls.Config
	last time.Time
	gap  time.Duration
	out  []Finding
	n    int
}

// Run performs the posture checks and returns the findings, worst first.
func Run(ctx context.Context, p *policy.Policy, recon bool, log func(string)) ([]Finding, error) {
	if log == nil {
		log = func(string) {}
	}
	base, err := url.Parse(p.Target.BaseURL)
	if err != nil {
		return nil, err
	}
	rps := p.Target.RequestsPerSecond
	if rps <= 0 {
		rps = 10
	}
	tr, err := netx.Transport(p)
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig.InsecureSkipVerify = insecureTLS
	s := &scanner{p: p, tls: tr.TLSClientConfig, base: base, gap: time.Duration(float64(time.Second) / rps),
		http: &http.Client{
			Timeout:       time.Duration(p.Target.TimeoutSeconds) * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     tr,
		}}

	log("Checking transport and certificate")
	s.transport(ctx)
	log("Checking response headers and cookies")
	home, hdr := s.get(ctx, "/")
	s.headers(hdr)
	s.cookies(hdr)
	s.disclosure(hdr)
	s.cors(ctx)
	_ = home
	if recon {
		log("Reconnaissance: checking for exposed sensitive files")
		s.exposed(ctx)
	}
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	out := s.out
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rank[out[j].Severity] < rank[out[j-1].Severity]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (s *scanner) add(sev, area, title, detail, fix, evidence, u string) {
	s.n++
	s.out = append(s.out, Finding{ID: fmt.Sprintf("PS-%03d", s.n), Severity: sev, Area: area,
		Title: title, Detail: detail, Fix: fix, Evidence: evidence, URL: u})
}

func (s *scanner) wait(ctx context.Context) error {
	if d := time.Until(s.last.Add(s.gap)); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.last = time.Now()
	return nil
}

// get fetches a path on the target host and returns the body and headers.
func (s *scanner) get(ctx context.Context, path string) ([]byte, http.Header) {
	if s.wait(ctx) != nil {
		return nil, http.Header{}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.p.Target.BaseURL, "/")+path, nil)
	if err != nil {
		return nil, http.Header{}
	}
	req.Header.Set("User-Agent", "TrustProof/1 (authorized posture check)")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, http.Header{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	resp.Header["__status"] = []string{fmt.Sprint(resp.StatusCode)}
	return body, resp.Header
}

func status(h http.Header) int {
	if v := h["__status"]; len(v) == 1 {
		n := 0
		fmt.Sscanf(v[0], "%d", &n)
		return n
	}
	return 0
}

func (s *scanner) transport(ctx context.Context) {
	if ip := net.ParseIP(s.base.Hostname()); s.base.Scheme != "https" && (s.base.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		s.add("info", "transport", "HTTPS was not checked, because the application runs on this machine",
			"Plain HTTP is normal for local development. Test a deployed copy to check its encryption.", "", "", s.p.Target.BaseURL)
		return
	}
	if s.base.Scheme != "https" {
		s.add("high", "transport", "The application is served over plain HTTP",
			"Traffic, including session tokens, travels unencrypted and can be read or changed on the network.",
			"Serve the application only over HTTPS and redirect HTTP to HTTPS.", "base_url is "+s.p.Target.BaseURL, s.p.Target.BaseURL)
		return
	}
	host := s.base.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	if s.wait(ctx) != nil {
		return
	}
	conf := s.tls.Clone()
	conf.MinVersion = tls.VersionTLS10
	d := &tls.Dialer{NetDialer: netx.Dialer(s.p.Hosted.PublicOnly), Config: conf}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		s.add("info", "transport", "Could not inspect the TLS certificate", err.Error(),
			"Check that the certificate is valid and served correctly.", "", s.p.Target.BaseURL)
		return
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if st.Version < tls.VersionTLS12 {
		s.add("high", "transport", "An obsolete TLS version is accepted",
			"TLS 1.0 and 1.1 are deprecated and have known weaknesses.",
			"Allow only TLS 1.2 and above.", tlsName(st.Version), s.p.Target.BaseURL)
	}
	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		left := time.Until(cert.NotAfter)
		switch {
		case left < 0:
			s.add("critical", "transport", "The TLS certificate has expired",
				"Browsers will refuse the site and users will see security warnings.",
				"Renew the certificate and automate renewal.", "expired "+cert.NotAfter.Format("2 Jan 2006"), s.p.Target.BaseURL)
		case left < 21*24*time.Hour:
			s.add("medium", "transport", "The TLS certificate expires soon",
				fmt.Sprintf("The certificate expires in %d days.", int(left.Hours()/24)),
				"Renew the certificate and automate renewal.", cert.NotAfter.Format("2 Jan 2006"), s.p.Target.BaseURL)
		}
	}
}

func tlsName(v uint16) string {
	return map[uint16]string{tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}[v]
}

type hdrCheck struct {
	name, sev, title, fix string
}

func (s *scanner) headers(h http.Header) {
	if status(h) == 0 {
		return
	}
	checks := []hdrCheck{
		{"Content-Security-Policy", "medium", "No Content-Security-Policy header", "Add a Content-Security-Policy to limit where scripts and other content may load from."},
		{"X-Content-Type-Options", "low", "No X-Content-Type-Options header", "Set X-Content-Type-Options to nosniff so browsers do not guess content types."},
		{"Referrer-Policy", "low", "No Referrer-Policy header", "Set a Referrer-Policy such as strict-origin-when-cross-origin."},
	}
	if s.base.Scheme == "https" && h.Get("Strict-Transport-Security") == "" {
		s.add("medium", "headers", "No Strict-Transport-Security header",
			"Without HSTS a browser can be downgraded to HTTP on the next visit.",
			"Add Strict-Transport-Security with a max-age of at least six months.", "", s.p.Target.BaseURL)
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		s.add("medium", "headers", "No clickjacking protection",
			"Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so the page can be framed by other sites.",
			"Set X-Frame-Options to DENY, or a CSP frame-ancestors rule.", "", s.p.Target.BaseURL)
	}
	for _, c := range checks {
		if h.Get(c.name) == "" {
			s.add(c.sev, "headers", c.title,
				"The header was absent from the response.", c.fix, "", s.p.Target.BaseURL)
		}
	}
}

func (s *scanner) cookies(h http.Header) {
	for _, c := range h["Set-Cookie"] {
		name, _, _ := strings.Cut(c, "=")
		low := strings.ToLower(c)
		var miss []string
		if s.base.Scheme == "https" && !strings.Contains(low, "secure") {
			miss = append(miss, "Secure")
		}
		if !strings.Contains(low, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if !strings.Contains(low, "samesite") {
			miss = append(miss, "SameSite")
		}
		if len(miss) > 0 {
			s.add("medium", "cookies", "Cookie "+strings.TrimSpace(name)+" is missing "+strings.Join(miss, ", "),
				"A session cookie without these flags is easier to steal or misuse across sites.",
				"Set the Secure, HttpOnly and SameSite attributes on session cookies.", "", s.p.Target.BaseURL)
		}
	}
}

func (s *scanner) disclosure(h http.Header) {
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := h.Get(name); v != "" && strings.ContainsAny(v, "0123456789") {
			s.add("low", "disclosure", "The "+name+" header reveals software and version",
				"Version banners help an attacker match known weaknesses to your stack.",
				"Remove or shorten the "+name+" header.", name+": "+v, s.p.Target.BaseURL)
		}
	}
}

// cors sends a cross-origin probe and reports a dangerous reflection.
func (s *scanner) cors(ctx context.Context) {
	if s.wait(ctx) != nil {
		return
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.p.Target.BaseURL, "/")+"/", nil)
	probe := "https://trustproof-cors-probe.example"
	req.Header.Set("Origin", probe)
	resp, err := s.http.Do(req)
	if err != nil {
		return
	}
	resp.Body.Close()
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	creds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case acao == probe && creds:
		s.add("high", "cors", "CORS reflects any origin and allows credentials",
			"The server echoes whatever Origin it is sent and allows credentials, so a malicious site can read authenticated responses.",
			"Allow only a fixed list of trusted origins, and do not combine a wildcard or reflected origin with credentials.", "Access-Control-Allow-Origin: "+acao, s.p.Target.BaseURL)
	case acao == "*" && creds:
		s.add("high", "cors", "CORS allows all origins with credentials",
			"A wildcard origin together with credentials lets any site read authenticated responses.",
			"Allow only specific trusted origins when credentials are permitted.", "Access-Control-Allow-Origin: *", s.p.Target.BaseURL)
	case acao == probe:
		s.add("low", "cors", "CORS reflects any origin",
			"The server echoes the requested Origin. Without credentials the risk is lower, but it is still worth restricting.",
			"Allow only a fixed list of trusted origins.", "Access-Control-Allow-Origin: "+acao, s.p.Target.BaseURL)
	}
}

// probe is a sensitive path and a signature that confirms a real exposure,
// so a single-page app that answers 200 for everything is not a false alarm.
type probe struct {
	path, sev, title, fix string
	sign                  func([]byte) bool
}

func contains(sub string) func([]byte) bool {
	return func(b []byte) bool { return strings.Contains(string(b), sub) }
}

func (s *scanner) exposed(ctx context.Context) {
	probes := []probe{
		{"/.env", "critical", "The .env file is exposed", "Block dotfiles at the web server and keep secrets out of the web root.", func(b []byte) bool {
			t := string(b)
			return !strings.Contains(t, "<html") && (strings.Contains(t, "APP_KEY") || strings.Contains(t, "DB_PASSWORD") || strings.Contains(t, "_SECRET"))
		}},
		{"/.git/HEAD", "critical", "The .git directory is exposed", "Block access to .git and do not deploy the repository into the web root.", contains("ref:")},
		{"/storage/logs/laravel.log", "high", "The Laravel log file is exposed", "Block access to storage and keep logs outside the web root.", contains("[20")},
		{"/server-status", "medium", "The Apache server-status page is exposed", "Restrict server-status to localhost.", contains("Apache Server Status")},
		{"/actuator/env", "high", "Spring Boot actuator env is exposed", "Secure or disable the actuator endpoints.", contains("\"propertySources\"")},
		{"/phpinfo.php", "high", "A phpinfo page is exposed", "Remove phpinfo pages from production.", contains("phpinfo()")},
		{"/.DS_Store", "low", "A .DS_Store file is exposed", "Block dotfiles and avoid deploying macOS metadata.", func(b []byte) bool { return len(b) > 8 && string(b[:4]) == "\x00\x00\x00\x01" }},
	}
	for _, pr := range probes {
		body, h := s.get(ctx, pr.path)
		if status(h) == 200 && pr.sign(body) {
			s.add(pr.sev, "exposure", pr.title,
				"This file should not be reachable over the web and may leak secrets or source code.",
				pr.fix, "GET "+pr.path+" returned 200 with matching content", strings.TrimRight(s.p.Target.BaseURL, "/")+pr.path)
		}
	}
	// A present security.txt is good practice; note its absence only as info.
	if body, h := s.get(ctx, "/.well-known/security.txt"); !(status(h) == 200 && contains("Contact")(body)) {
		s.add("info", "exposure", "No security.txt is published",
			"A security.txt tells researchers how to report issues to you.",
			"Publish /.well-known/security.txt with a contact address.", "", s.p.Target.BaseURL)
	}
}
