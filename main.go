// TrustProof checks that an application enforces its own permission rules,
// through its API and through the tools it offers to AI agents.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bonny939/trustproof/internal/browser"
	"github.com/bonny939/trustproof/internal/demo"
	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/importer"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/report"
	"github.com/bonny939/trustproof/internal/whitebox"
)

const usage = `TrustProof proves who can and cannot get at what in your application.

  trustproof demo                       try it on a built-in app with planted flaws
  trustproof init --laravel routes.json draft a policy from: php artisan route:list --json
  trustproof init --openapi api.json    draft a policy from an OpenAPI file
  trustproof init --har traffic.har     draft a policy from captured browser traffic (HAR)
  trustproof init --openapi-url URL     draft a policy from a live OpenAPI/Swagger URL
  trustproof init --graphql-url URL     draft a policy from a live GraphQL endpoint (introspection)
  trustproof whitebox --src app/        read source for endpoints missing auth checks
  trustproof run --policy policy.yml    run the tests and write the report
  trustproof keygen                     create a key to sign reports with
  trustproof verify FOLDER --pub KEY    check that a report was not edited
  trustproof serve --addr :8080         run the hosted app (accounts, billing, upload + server scans)
  trustproof version                    print the version

Exit codes: 0 all rules held, 1 a way past the rules was found,
2 the tool could not run, 3 no bypass found but the proof is incomplete.
Add -h after a command to see its options. Only test systems you own or have
written permission to test.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := dispatch(ctx, os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func dispatch(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(usage)
		return 0, nil
	}
	switch args[0] {
	case "run":
		return run(ctx, args[1:])
	case "demo":
		return runDemo(ctx, args[1:])
	case "init":
		return 0, initPolicy(args[1:])
	case "whitebox":
		return whiteboxCmd(args[1:])
	case "keygen":
		return 0, keygen(args[1:])
	case "verify":
		return 0, verify(args[1:])
	case "serve":
		return 0, serve(ctx, args[1:])
	case "version", "--version", "-v":
		fmt.Printf("TrustProof %s\n", versionString())
		return 0, nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0, nil
	}
	return 0, fmt.Errorf("unknown command %q. Run trustproof help", args[0])
}

// browserCapture returns a function that drives Chrome as one identity and
// screenshots what it can see. If the identity defines a browser_login, it
// signs in through the form with real typing and a click; otherwise it injects
// the identity's request headers (for example a bearer token).
func browserCapture(ch *browser.Chrome, p *policy.Policy) func(string, string, string, map[string]string, string) ([]byte, bool, error) {
	return func(identity, door, url string, headers map[string]string, marker string) ([]byte, bool, error) {
		s, err := ch.Open()
		if err != nil {
			return nil, false, err
		}
		defer s.Close()
		id := p.Who(identity)
		if id.BrowserLogin != nil {
			bl := id.BrowserLogin
			pass, err := policy.ExpandEnv("${" + bl.PassEnv + "}")
			if err != nil {
				return nil, false, err
			}
			if err := s.Navigate(bl.URL); err != nil {
				return nil, false, err
			}
			if err := s.Type(bl.UserAt, bl.User); err != nil {
				return nil, false, err
			}
			if err := s.Type(bl.PassAt, pass); err != nil {
				return nil, false, err
			}
			if err := s.Click(bl.SubmitAt); err != nil {
				return nil, false, err
			}
		} else if err := s.SetHeaders(headers); err != nil {
			return nil, false, err
		}
		if err := s.Navigate(url); err != nil {
			return nil, false, err
		}
		text, _ := s.Text()
		onScreen := marker != "" && strings.Contains(text, marker)
		png, err := s.Screenshot()
		return png, onScreen, err
	}
}

func run(ctx context.Context, args []string) (int, error) {
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	path := f.String("policy", "trustproof.yml", "policy file")
	out := f.String("out", "trustproof-report", "folder for the report")
	writes := f.Bool("allow-writes", false, "also test operations that change data")
	prod := f.Bool("allow-production", false, "allow read-only tests against production")
	release := f.String("release", "", "version or commit being tested, shown in the report")
	plan := f.Bool("plan", false, "show what would be tested without sending anything")
	key := f.String("key", "", "sign the report with this key file")
	base := f.String("baseline", "", "evidence.json from an earlier run; only new findings fail")
	waivers := f.String("waivers", "", "file of accepted finding IDs to suppress from the pass/fail decision (still shown in the report)")
	browse := f.Bool("browser", false, "drive a real browser to capture screenshot proof and a signed PDF (needs Chrome)")
	noPosture := f.Bool("no-posture", false, "skip the posture checks (transport, headers, cookies, CORS)")
	noRecon := f.Bool("no-recon", false, "skip the read-only sweep for exposed sensitive files")
	noBypass := f.Bool("no-bypass", false, "skip the bypass battery (method, extension, traversal, parameter tricks on refusals that held)")
	rateCheck := f.Bool("rate-check", false, "also send a small bounded burst to one endpoint to check for rate limiting (API4); active probe, off by default")
	ratePath := f.String("rate-path", "", "endpoint for --rate-check (defaults to a sign-in path or /)")
	noConfirm := f.Bool("no-confirm", false, "skip re-running each leak to confirm it reproduces (the confirm pass cuts false positives)")
	maxReq := f.Int("max-requests", -1, "hard ceiling on total requests to the target (overrides target.max_requests; -1 keeps the policy value)")
	src := f.String("src", "", "also run whitebox source analysis over this app source directory")
	routes := f.String("routes", "", "php artisan route:list --json output, to suppress endpoints guarded by middleware")
	if err := f.Parse(args); err != nil {
		return 2, err
	}
	p, err := policy.Load(*path)
	if err != nil {
		return 2, err
	}
	if *release != "" {
		p.Release = *release
	}
	if *maxReq >= 0 {
		p.Target.MaxRequests = *maxReq
	}
	if *plan {
		showPlan(p, *writes)
		return 0, nil
	}
	if miss := p.MissingEnv(); len(miss) > 0 {
		return 2, fmt.Errorf("the policy uses variables that are not set:\n  %s\nSet them to the test users' credentials, then run again", strings.Join(miss, "\n  "))
	}
	return execute(ctx, p, *out, *key, *base, *waivers, *browse, *src, *routes, engine.Options{Writes: *writes, Production: *prod,
		Posture: !*noPosture, Recon: !*noRecon, Bypass: !*noBypass, Rate: *rateCheck, RatePath: *ratePath, NoConfirm: *noConfirm})
}

func execute(ctx context.Context, p *policy.Policy, out, keyPath, basePath, waiversPath string, browse bool, srcDir, routesPath string, o engine.Options) (int, error) {
	// Problems with the key, baseline or waivers should surface before the tests run.
	var key ed25519.PrivateKey
	var base *report.Doc
	var waivers map[string]string
	var err error
	if keyPath != "" {
		if key, err = report.ReadKey(keyPath); err != nil {
			return 2, err
		}
	}
	if basePath != "" {
		if base, err = report.ReadDoc(basePath); err != nil {
			return 2, err
		}
	}
	if waiversPath != "" {
		if waivers, err = report.ReadWaivers(waiversPath); err != nil {
			return 2, err
		}
	}
	o.Log = func(s string) { fmt.Println("  " + s) }
	var render report.PDFRenderer
	if browse {
		chromePath := browser.Find()
		if chromePath == "" {
			fmt.Println("No Chrome or Edge found, so screenshots and PDF are skipped. Set TRUSTPROOF_CHROME to its path to enable them.")
		} else {
			ch, err := browser.Launch(chromePath, 1280, 900, 40*time.Second)
			if err != nil {
				return 2, err
			}
			defer ch.Close()
			o.Capture = browserCapture(ch, p)
			render = ch.RenderPDF
		}
	}
	fmt.Printf("Testing %s at %s\n", p.App, p.Target.BaseURL)
	r, err := engine.Execute(ctx, p, o)
	if err != nil {
		return 2, err
	}
	d := report.Build(p, r, base)
	d.ApplyWaivers(waivers)
	var routesJSON []byte
	if routesPath != "" {
		routesJSON, _ = os.ReadFile(routesPath)
	}
	if srcDir != "" {
		fmt.Println("Reading source for whitebox analysis:", srcDir)
		wf, err := whitebox.Audit(srcDir, routesJSON, func(s string) { fmt.Println("  " + s) })
		if err != nil {
			fmt.Println("  whitebox analysis skipped:", err)
		} else {
			d.AttachWhitebox(wf)
		}
	}
	if err := report.Write(out, d, p, r, key, render); err != nil {
		return 2, err
	}
	fmt.Printf("\n%d tests, %d requests. Held %d, worked %d, got through %d, not settled %d.\n", len(d.Tests), d.Requests,
		d.Counts["held"], d.Counts["worked"], d.Counts["violation"], d.Counts["suspected"]+d.Counts["broken"]+d.Counts["inconclusive"])
	if len(d.Posture) > 0 {
		fmt.Printf("Posture: critical %d, high %d, medium %d, low %d, info %d.\n",
			d.PostureCounts["critical"], d.PostureCounts["high"], d.PostureCounts["medium"], d.PostureCounts["low"], d.PostureCounts["info"])
	}
	for _, x := range d.Findings {
		tag := ""
		if d.Compared && x.New {
			tag = " (new)"
		}
		if d.Waived[x.ID] {
			tag = " (waived)"
		}
		fmt.Printf("  %-8s %s%s\n", strings.ToUpper(x.Severity), x.Title, tag)
	}
	for _, x := range d.Fixed {
		fmt.Printf("  FIXED    %s\n", x.Title)
	}
	for _, x := range d.Untested {
		fmt.Printf("  UNPROVEN %s\n", x.Title)
	}
	if len(d.Hints) > 0 {
		fmt.Println("\nFix these first, because they stop most tests from proving anything:")
		for _, h := range d.Hints {
			fmt.Println("  - " + h)
		}
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		printGitHubAnnotations(d)
	}
	fmt.Printf("\nReport: %s\nProof of concept: %s\nCI results: %s\n", filepath.Join(out, report.HTMLFile), filepath.Join(out, report.ReproduceFile), filepath.Join(out, report.JUnitFile))
	for _, x := range d.Whitebox {
		fmt.Printf("  %-8s %s\n", strings.ToUpper(x.Severity), x.Title)
	}
	switch {
	case d.NewFindings() > 0 || d.SeverePosture() || d.SevereWhitebox():
		return 1, nil
	case d.Result == "incomplete" || len(d.Untested) > 0:
		fmt.Println("No new bypass was found, but some tests did not settle. See the report.")
		return 3, nil
	}
	return 0, nil
}

// printGitHubAnnotations emits workflow commands GitHub Actions renders as
// inline error/warning annotations on the run, so findings surface on the PR
// itself and not only in the uploaded artifacts.
func printGitHubAnnotations(d *report.Doc) {
	esc := func(s string) string {
		s = strings.ReplaceAll(s, "%", "%25")
		s = strings.ReplaceAll(s, "\r", "")
		return strings.ReplaceAll(s, "\n", "%0A")
	}
	for _, x := range d.Findings {
		if d.Waived[x.ID] {
			continue
		}
		level := "warning"
		if x.Severity == "critical" || x.Severity == "high" {
			level = "error"
		}
		fmt.Printf("::%s title=TrustProof %s (%s)::%s\n", level, strings.ToUpper(x.Severity), x.ID, esc(x.Title+" — "+x.What))
	}
	for _, p := range d.Posture {
		if (p.Severity == "critical" || p.Severity == "high") && !d.Waived[p.ID] {
			fmt.Printf("::error title=TrustProof posture %s::%s\n", strings.ToUpper(p.Severity), esc(p.Title+" — "+p.Detail))
		}
	}
}

func showPlan(p *policy.Policy, writes bool) {
	refuse, allow := 0, 0
	fmt.Printf("%s at %s, %s\n\n", p.App, p.Target.BaseURL, p.Environment)
	for _, op := range p.Operations {
		note := ""
		if op.Kind == "write" && !writes {
			note = " (skipped unless --allow-writes is given)"
		}
		fmt.Printf("%s%s\n", op.Name, note)
		for _, r := range p.Of(op) {
			var yes, no []string
			for _, id := range p.People() {
				if ok, hide := p.Decide(id, op.Name, r); ok {
					n := id.Name
					if len(hide) > 0 {
						n += " without " + strings.Join(hide, ", ")
					}
					yes = append(yes, n)
				} else {
					no = append(no, id.Name)
				}
			}
			name := "no record"
			if r != nil {
				name = r.Name
			}
			doors := len(op.Doors())
			if note == "" {
				allow, refuse = allow+len(yes)*doors, refuse+len(no)*doors
			}
			fmt.Printf("  %-24s allow: %s\n  %-24s refuse: %s\n", name, orNone(yes), "", orNone(no))
		}
	}
	fmt.Printf("\n%d checks that must be refused, up to %d that must be allowed. Nothing was sent.\n", refuse, allow)
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "nobody"
	}
	return strings.Join(l, "; ")
}

func runDemo(ctx context.Context, args []string) (int, error) {
	f := flag.NewFlagSet("demo", flag.ContinueOnError)
	fixed := f.Bool("fixed", false, "use the corrected version of the demo app")
	serve := f.Bool("serve", false, "keep the demo app running instead of testing it")
	out := f.String("out", "trustproof-demo", "folder for the report")
	key := f.String("key", "", "sign the report with this key file")
	base := f.String("baseline", "", "evidence.json from an earlier demo run")
	browse := f.Bool("browser", false, "capture screenshot proof and a signed PDF (needs Chrome)")
	noRecon := f.Bool("no-recon", false, "skip the read-only sweep for exposed sensitive files")
	if err := f.Parse(args); err != nil {
		return 2, err
	}
	app := demo.New(*fixed)
	addr := "127.0.0.1:0"
	if *serve {
		addr = "127.0.0.1:8099"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return 2, err
	}
	srv := &http.Server{Handler: app.Handler()}
	go srv.Serve(l)
	defer srv.Close()
	if *serve {
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return 2, err
		}
		pol := filepath.Join(*out, "policy.yml")
		if err := os.WriteFile(pol, demo.PolicyYAML, 0o644); err != nil {
			return 2, err
		}
		fmt.Printf("Demo app running at http://%s. Press Ctrl+C to stop.\nPolicy written to %s\n\nSet these in another terminal first:\n", addr, pol)
		for _, n := range []string{"DEMO_AMINA", "DEMO_BRIAN", "DEMO_CHEBET", "DEMO_DAUDI", "DEMO_RESET"} {
			fmt.Printf("  %s=%s\n", n, demo.Tokens[n])
		}
		<-ctx.Done()
		return 0, nil
	}
	for n, v := range demo.Tokens {
		os.Setenv(n, v)
	}
	p, err := policy.Parse(demo.PolicyYAML)
	if err != nil {
		return 2, err
	}
	p.Target.BaseURL = "http://" + l.Addr().String()
	p.Target.MCPURL = p.Target.BaseURL + "/mcp"
	return execute(ctx, p, *out, *key, *base, "", *browse, "", "", engine.Options{Writes: true, Posture: true, Recon: !*noRecon, Bypass: true})
}

func initPolicy(args []string) error {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	laravel := f.String("laravel", "", "output of php artisan route:list --json")
	openapi := f.String("openapi", "", "OpenAPI 3 file")
	har := f.String("har", "", "a captured HAR file (browser DevTools: Network → Export HAR)")
	mobile := f.Bool("mobile", false, "with --har: treat it as a mobile-app capture (mitmproxy/Charles/Burp) and drop third-party telemetry hosts")
	openapiURL := f.String("openapi-url", "", "fetch a live OpenAPI/Swagger JSON URL and draft from it")
	graphqlURL := f.String("graphql-url", "", "run GraphQL introspection against a live endpoint and draft from it")
	out := f.String("out", "trustproof.yml", "policy file to create")
	if err := f.Parse(args); err != nil {
		return err
	}
	given := 0
	for _, s := range []string{*laravel, *openapi, *har, *openapiURL, *graphqlURL} {
		if s != "" {
			given++
		}
	}
	if given != 1 {
		return errors.New("give exactly one of --laravel, --openapi, --har, --openapi-url, or --graphql-url")
	}
	var text string
	var err error
	switch {
	case *graphqlURL != "":
		intro, ferr := introspectGraphQL(*graphqlURL)
		if ferr != nil {
			return ferr
		}
		text, err = importer.GraphQL(intro, *graphqlURL)
	case *openapiURL != "":
		body, ferr := fetchURL(*openapiURL)
		if ferr != nil {
			return ferr
		}
		text, err = importer.OpenAPI(body)
	default:
		src, rerr := os.ReadFile(*laravel + *openapi + *har)
		if rerr != nil {
			return rerr
		}
		read := importer.Laravel
		switch {
		case *openapi != "":
			read = importer.OpenAPI
		case *har != "" && *mobile:
			read = importer.HARMobile
		case *har != "":
			read = importer.HAR
		}
		text, err = read(src)
	}
	if err != nil {
		return err
	}
	w, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists and was left as it is. Choose another name with --out", *out)
	}
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := w.WriteString(text); err != nil {
		return err
	}
	fmt.Printf("Wrote %s. Next:\n  1. Open it and fill in the lines marked TODO.\n  2. See what would be tested, without sending anything: trustproof run --policy %[1]s --plan\n  3. Run it: trustproof run --policy %[1]s\n", *out)
	return nil
}

// fetchURL downloads an API description (OpenAPI/Swagger JSON) from a URL.
func fetchURL(url string) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("could not fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("fetching %s returned HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// introspectGraphQL sends the standard introspection query to a GraphQL
// endpoint and returns the raw response for the importer to parse.
func introspectGraphQL(endpoint string) ([]byte, error) {
	const q = `query{__schema{queryType{name} types{kind name fields{name args{name type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}} type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}`
	body, _ := json.Marshal(map[string]string{"query": q})
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the GraphQL endpoint %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("introspection against %s returned HTTP %d (introspection may be disabled)", endpoint, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

func whiteboxCmd(args []string) (int, error) {
	f := flag.NewFlagSet("whitebox", flag.ContinueOnError)
	src := f.String("src", "", "application source directory (for example a Laravel project or its app/ folder)")
	app := f.String("app", "Application", "name shown in the report")
	routes := f.String("routes", "", "php artisan route:list --json output, to suppress endpoints guarded by middleware")
	out := f.String("out", "trustproof-whitebox", "folder for the report")
	key := f.String("key", "", "sign the report with this key file")
	if err := f.Parse(args); err != nil {
		return 2, err
	}
	if *src == "" {
		return 2, errors.New("give --src pointing at the application source")
	}
	var err error
	var routesJSON []byte
	if *routes != "" {
		if routesJSON, err = os.ReadFile(*routes); err != nil {
			return 2, err
		}
	}
	fs, err2 := whitebox.Audit(*src, routesJSON, func(s string) { fmt.Println("  " + s) })
	if err2 != nil {
		return 2, err2
	}
	var k ed25519.PrivateKey
	if *key != "" {
		if k, err = report.ReadKey(*key); err != nil {
			return 2, err
		}
	}
	p := &policy.Policy{App: *app, Environment: "source", Path: "source"}
	run := &engine.Run{Started: time.Now().UTC(), Finished: time.Now().UTC()}
	d := report.Build(p, run, nil)
	d.AttachWhitebox(fs)
	if err := report.Write(*out, d, p, nil, k, nil); err != nil {
		return 2, err
	}
	counts := d.WhiteboxCounts
	fmt.Printf("\n%d leads: high %d, medium %d, low %d.\n", len(fs), counts["high"], counts["medium"], counts["low"])
	for _, x := range fs {
		fmt.Printf("  %-8s %s  (%s:%d)\n", strings.ToUpper(x.Severity), x.Title, x.File, x.Line)
	}
	fmt.Printf("\nReport: %s\n", filepath.Join(*out, report.HTMLFile))
	if d.SevereWhitebox() {
		return 1, nil
	}
	return 0, nil
}

func keygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := f.String("out", "trustproof", "name for the key files")
	if err := f.Parse(args); err != nil {
		return err
	}
	pub, err := report.NewKey(*out)
	if err != nil {
		return err
	}
	fmt.Printf("Created %s.key (keep it secret) and %s.pub (share it).\nFingerprint: %s\n", *out, *out, report.Fingerprint(pub))
	return nil
}

func verify(args []string) error {
	dir := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir, args = args[0], args[1:]
	}
	f := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := f.String("pub", "", "public key of the signer you trust")
	if err := f.Parse(args); err != nil {
		return err
	}
	if dir == "" {
		dir = f.Arg(0)
	}
	if dir == "" {
		return errors.New("name the report folder to check")
	}
	var trusted ed25519.PublicKey
	var err error
	if *pubPath != "" {
		if trusted, err = report.ReadPublic(*pubPath); err != nil {
			return err
		}
	}
	s, pub, err := report.Verify(dir, trusted)
	if err != nil {
		return err
	}
	fmt.Printf("The report has not been changed since it was signed on %s.\nSigner: %s\n", s.SignedAt, report.Fingerprint(pub))
	if trusted == nil {
		fmt.Println("The signer is not confirmed. Compare the fingerprint with one you got from them directly, or pass --pub.")
	}
	return nil
}
