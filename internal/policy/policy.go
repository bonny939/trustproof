// Package policy loads and checks the file that says who may do what.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/bonny939/trustproof/internal/miniyaml"
)

// Str accepts text, numbers and true/false, so ids need no quotes.
type Str string

func (s *Str) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = Str(v)
		return nil
	}
	if len(b) > 0 && (b[0] == '{' || b[0] == '[') {
		return fmt.Errorf("expected plain text")
	}
	if string(b) != "null" {
		*s = Str(b)
	}
	return nil
}

type Policy struct {
	Version       int          `json:"version"`
	App           string       `json:"app"`
	Release       string       `json:"release"`
	Environment   string       `json:"environment"`
	AuthorizedBy  string       `json:"authorized_by"`
	Authorization string       `json:"authorization"`
	Target        Target       `json:"target"`
	Reset         *HTTPCall    `json:"reset"`
	Identities    []Identity   `json:"identities"`
	Records       []Record     `json:"records"`
	Operations    []Operation  `json:"operations"`
	Permissions   []Permission `json:"permissions"`
	Workflows     []Workflow   `json:"workflows"`
	Reachability  []ReachCheck `json:"reachability"`
	// Hosted is set by the hosted service, never by the policy file.
	Hosted Hosted `json:"-"`

	SHA256 string `json:"-"`
	Path   string `json:"-"`
	Source []byte `json:"-"`
}

type Target struct {
	BaseURL           string  `json:"base_url"`
	MCPURL            string  `json:"mcp_url"`
	RequestsPerSecond float64 `json:"requests_per_second"`
	TimeoutSeconds    int     `json:"timeout_seconds"`
	// MaxRequests is a hard ceiling on the total number of requests a run may
	// send to this target. 0 means no ceiling. It is a guardrail against a
	// misconfigured matrix hammering a live system; --max-requests overrides it.
	MaxRequests int `json:"max_requests"`
	// Concurrency is how many requests may be in flight at once. 0 or 1 keeps
	// the original strictly-sequential behaviour. The global rate limit still
	// applies, so this speeds up large matrices without raising the request rate.
	Concurrency int `json:"concurrency"`
	// TenantKey names a request value that carries the tenant, such as the
	// X-Tenant-ID header. When set, TrustProof tests whether the server scopes
	// data by this client-supplied value instead of by the session (CWE-639,
	// the tenant-isolation failure behind most multi-tenant SaaS breaches).
	TenantKey   string `json:"tenant_key"`
	TenantKeyIn string `json:"tenant_key_in"` // header (default), query, or body
	// ProtectedFields are properties a client must never set on itself (role,
	// tenant_id, balance...). The mass-assignment tactic injects these on writes
	// and confirms via read-back. Empty uses a built-in default list.
	ProtectedFields []string `json:"protected_fields"`
	// GraphQLURL is the single GraphQL endpoint, used by operations that declare
	// a graphql query. Authorization on GraphQL is tested exactly like REST:
	// every identity runs the query, and a leak is the victim's canary coming
	// back in the response.
	GraphQLURL string `json:"graphql_url"`
	// Client certificate for mutual TLS, when the target requires it to be
	// reached at all. Paths to PEM files; ClientCA is optional (to trust a
	// private CA). Applied to the whole run's transport.
	ClientCert string `json:"client_cert"`
	ClientKey  string `json:"client_key"`
	ClientCA   string `json:"client_ca"`
}

type Identity struct {
	Name     string `json:"name"`
	Tenant   string `json:"tenant"`
	TenantID string `json:"tenant_id"` // concrete value the server would see for this tenant (for tenant-key tests)
	Role     string `json:"role"`
	// Groups are the directory (AD/LDAP) or application groups this identity
	// belongs to. A permission's allow list matches the identity's role or any
	// of its groups, so group-based (AD/LDAP-backed) authorization is tested the
	// same way role-based authorization is.
	Groups       []string       `json:"groups"`
	Headers      map[string]Str `json:"headers"`
	Login        *Login         `json:"login"`
	BrowserLogin *BrowserLogin  `json:"browser_login"`
	Auth         *Auth          `json:"auth"`
}

// BrowserLogin drives a real sign-in form in the browser: it types the user
// name and password into the named fields and clicks the submit button.
type BrowserLogin struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	UserAt   string `json:"user_selector"`
	PassAt   string `json:"password_selector"`
	PassEnv  string `json:"password_env"`
	SubmitAt string `json:"submit_selector"`
}

type Login struct {
	Path       string         `json:"path"`
	Body       map[string]any `json:"body"`
	TokenField string         `json:"token_field"`
	// CSRFField is a JSON path in the login response holding a CSRF token; when
	// set, the token is sent on every later request in the CSRFHeader (default
	// X-CSRF-Token). This is what session-and-form apps need to pass writes.
	CSRFField  string `json:"csrf_field"`
	CSRFHeader string `json:"csrf_header"`
	// RefreshSeconds re-signs in this identity once its session is older than
	// this many seconds, so a long scan does not silently start getting 401s
	// (which would under-report). 0 means never refresh. Refresh is by elapsed
	// time only, never in reaction to a refusal, so it can never mask a finding.
	RefreshSeconds int `json:"refresh_seconds"`
}

type Record struct {
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	Tenant string         `json:"tenant"`
	Owner  string         `json:"owner"`
	Canary string         `json:"canary"`
	Fields map[string]Str `json:"fields"`
}

type HTTPCall struct {
	Method  string         `json:"method"`
	Path    string         `json:"path"`
	Body    any            `json:"body"`
	Headers map[string]Str `json:"headers"`
}

type MCPCall struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

type GraphQLCall struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

type Operation struct {
	Name          string       `json:"name"`
	On            string       `json:"acts_on"`
	Kind          string       `json:"kind"`
	HTTP          *HTTPCall    `json:"http"`
	Web           *HTTPCall    `json:"web"`
	MCP           *MCPCall     `json:"mcp"`
	GraphQL       *GraphQLCall `json:"graphql"`
	GRPC          *GRPCCall    `json:"grpc"`
	Check         string       `json:"check"`
	Destructive   bool         `json:"destructive"`
	RefusedStatus []int        `json:"refused_status"`
	Protected     []string     `json:"protected"` // properties this write must not let a client set (overrides the target default)
}

// Doors lists the ways in that this operation can be tested through.
func (o Operation) Doors() []string {
	var d []string
	if o.HTTP != nil {
		d = append(d, "api")
	}
	if o.MCP != nil {
		d = append(d, "agent")
	}
	if o.GraphQL != nil {
		d = append(d, "graphql")
	}
	if o.GRPC != nil {
		d = append(d, "grpc")
	}
	// Pages go last: the values to look for on them come from the others.
	if o.Web != nil {
		d = append(d, "web")
	}
	return d
}

// Workflow is a multi-step authorization check: some privilege breaks only
// appear in sequence, where one action is reachable only after another has put
// the record into the right state. The setup operations are run first (each as
// a user allowed to perform it), then the step under test is attempted as the
// named identity, and the result is judged against expect. Example: a staff
// member submits an invoice (setup), then tries to approve their own submission
// (step) when only a manager may approve (expect: refuse).
type Workflow struct {
	Name   string   `json:"name"`
	Record string   `json:"record"` // record all steps act on
	Setup  []string `json:"setup"`  // operations to run first, as their allowed actor
	Step   string   `json:"step"`   // the operation under test
	As     string   `json:"as"`     // identity that attempts the step (default anonymous)
	Expect string   `json:"expect"` // refuse (default) or allow
}

type Permission struct {
	Allow  []string `json:"allow"`
	To     []string `json:"to"`
	Where  string   `json:"where"`
	Except string   `json:"except"`
	Hide   []string `json:"hide"`
}

// Auth is an identity's authentication scheme beyond static headers or the
// simple login POST. It covers how real APIs and mobile backends carry identity.
type Auth struct {
	OAuth2 *OAuth2 `json:"oauth2"`
	HMAC   *HMAC   `json:"hmac"`
}

// OAuth2 fetches a bearer token with the client-credentials or password grant,
// the two flows an automated test can drive without a browser. The token is
// refreshed on the identity's login.refresh_seconds cadence like any other.
type OAuth2 struct {
	TokenURL     string `json:"token_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Scope        string `json:"scope"`
	Grant        string `json:"grant"` // client_credentials (default) or password
	Username     string `json:"username"`
	Password     string `json:"password"`
	TokenField   string `json:"token_field"` // defaults to access_token
	// RefreshSeconds fetches a new token once the current one is this old.
	RefreshSeconds int `json:"refresh_seconds"`
}

// HMAC signs every request this identity sends, the way signed APIs expect. The
// signing string is a template over {method} {path} {body} {ts}; the signature
// (hex) goes in Header, and the timestamp, if TimestampHeader is set, is sent
// alongside so the server can recompute it.
type HMAC struct {
	Secret          string `json:"secret"`
	Header          string `json:"header"` // defaults to X-Signature
	Algo            string `json:"algo"`   // sha256 (default) or sha512
	Template        string `json:"template"`
	Prefix          string `json:"prefix"` // optional prefix on the header value
	TimestampHeader string `json:"timestamp_header"`
}

// GRPCCall tests a gRPC service over the Connect / gRPC-Web JSON protocol (no
// .proto needed): a unary POST to /<service>/<method> with a JSON message. This
// is the testable surface most gRPC services expose through grpc-gateway,
// Connect, or gRPC-Web; binary protobuf framing is not attempted.
type GRPCCall struct {
	Service string         `json:"service"`
	Method  string         `json:"method"`
	Message map[string]any `json:"message"`
}

// ReachCheck is a segmentation test: whether an identity (or the anonymous
// visitor) can reach a URL it should not. It is the in-scope slice of "network"
// testing, declared host by host, not a scanner.
type ReachCheck struct {
	Name   string `json:"name"`
	From   string `json:"from"`   // identity name, or empty / anonymous
	URL    string `json:"url"`    // absolute URL to attempt
	Expect string `json:"expect"` // refuse (default) or allow
}

const Anonymous = "anonymous"

// Relationship between an identity and a record.
const (
	Own    = "own"
	Same   = "same-tenant"
	Other  = "other-tenant"
	NoneRe = "no-record"
)

var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load reads a policy file (YAML subset or JSON) and validates it.
func Load(path string) (*Policy, error) {
	src, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no policy file at %s. Create one with trustproof init, name yours with --policy, or see it work first with trustproof demo", path)
	}
	if err != nil {
		return nil, err
	}
	p, err := Parse(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.Path = path
	return p, nil
}

var (
	todoRe  = regexp.MustCompile(`:\s*"?TODO"?\s*(?:[,}#]|$)|:\s*"?TODO (?:name of the application|who gave permission for this test)`)
	draftRe = regexp.MustCompile(`:\s*https://staging\.example\.com\s*# TODO`)
)

// unfinished lists the placeholder lines of a draft, all at once, so that a new
// user can fix the file in one pass and no test ever runs against a placeholder.
func unfinished(src []byte) error {
	var left []string
	for i, line := range strings.Split(string(src), "\n") {
		text := strings.TrimSpace(line)
		if !strings.HasPrefix(text, "#") && (todoRe.MatchString(text) || draftRe.MatchString(text)) {
			left = append(left, fmt.Sprintf("line %d: %s", i+1, text))
		}
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("this draft is not finished. Fill in these lines:\n  %s", strings.Join(left, "\n  "))
}

// MissingEnv returns the ${NAME} variables the policy uses that are not set.
func (p *Policy) MissingEnv() []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(p.Source), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range envRe.FindAllStringSubmatch(line, -1) {
			if os.Getenv(m[1]) == "" && !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}

func Parse(src []byte) (*Policy, error) {
	if err := unfinished(src); err != nil {
		return nil, err
	}
	js := src
	if t := bytes.TrimSpace(src); len(t) == 0 || t[0] != '{' {
		tree, err := miniyaml.Parse(src)
		if err != nil {
			return nil, err
		}
		if js, err = json.Marshal(tree); err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	p := &Policy{}
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("%s", strings.TrimPrefix(err.Error(), "json: "))
	}
	sum := sha256.Sum256(src)
	p.SHA256 = hex.EncodeToString(sum[:])
	p.Source = src
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) validate() error {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }

	if p.Version != 1 {
		add("version must be 1")
	}
	if p.App == "" {
		add("app: give the application a name")
	}
	switch p.Environment {
	case "local", "test", "staging", "production":
	default:
		add("environment must be local, test, staging or production")
	}
	if p.AuthorizedBy == "" || strings.HasPrefix(p.AuthorizedBy, "TODO") {
		add("authorized_by: name the person who gave permission for this test")
	}
	if u, err := url.Parse(p.Target.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("target.base_url must be a full http or https address")
	}
	if p.Target.MCPURL != "" {
		if u, err := url.Parse(p.Target.MCPURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("target.mcp_url must be a full http or https address")
		}
	}
	if p.Target.RequestsPerSecond == 0 {
		p.Target.RequestsPerSecond = 10
	}
	if p.Target.RequestsPerSecond < 0 {
		add("target.requests_per_second must be above 0")
	}
	if p.Target.TimeoutSeconds <= 0 {
		p.Target.TimeoutSeconds = 20
	}
	if p.Target.MaxRequests < 0 {
		add("target.max_requests must be 0 (no ceiling) or a positive number")
	}
	if p.Target.Concurrency < 0 {
		add("target.concurrency must be 0 (sequential) or a positive number")
	}

	roles := map[string]bool{Anonymous: true}
	people := map[string]Identity{}
	for i, id := range p.Identities {
		if id.Name == "" || id.Role == "" {
			add("identities[%d]: name and role are required", i+1)
			continue
		}
		if id.Name == Anonymous || id.Role == Anonymous {
			add("identities: %q is added for you, do not define it", Anonymous)
		}
		if _, dup := people[id.Name]; dup {
			add("identity %q is defined twice", id.Name)
		}
		if len(id.Headers) == 0 && id.Login == nil && id.Auth == nil && id.BrowserLogin == nil {
			add("identity %q needs headers, a login, or an auth block", id.Name)
		}
		if id.Login != nil && id.Login.Path == "" {
			add("identity %q: login needs path and token_field", id.Name)
		}
		people[id.Name] = id
		roles[id.Role] = true
		for _, g := range id.Groups {
			roles[g] = true // a group an allow list may reference, same as a role
		}
	}
	if len(people) == 0 {
		add("identities: at least one test user is required")
	}

	types := map[string]bool{}
	names := map[string]bool{}
	for i, r := range p.Records {
		label := r.Name
		if label == "" {
			add("records[%d]: name is required", i+1)
			continue
		}
		if names[label] {
			add("record %q is defined twice", label)
		}
		names[label] = true
		if r.Type == "" || r.Tenant == "" {
			add("record %q: type and tenant are required", label)
		}
		if len(r.Canary) < 8 {
			add("record %q: canary must be at least 8 characters of unique text stored inside the record", label)
		}
		for _, o := range p.Records[:i] {
			if r.Canary != "" && o.Canary != "" && (strings.Contains(o.Canary, r.Canary) || strings.Contains(r.Canary, o.Canary)) {
				add("records %q and %q need canaries that do not overlap", o.Name, label)
			}
		}
		if r.Owner != "" {
			if o, ok := people[r.Owner]; !ok {
				add("record %q: owner %q is not one of the identities", label, r.Owner)
			} else if o.Tenant != r.Tenant {
				add("record %q: owner %q belongs to a different tenant", label, r.Owner)
			}
		}
		types[r.Type] = true
	}

	ops := map[string]Operation{}
	for i := range p.Operations {
		o := &p.Operations[i]
		if o.Name == "" {
			add("operations[%d]: name is required", i+1)
			continue
		}
		if _, dup := ops[o.Name]; dup {
			add("operation %q is defined twice", o.Name)
		}
		if o.Kind != "read" && o.Kind != "list" && o.Kind != "write" {
			add("operation %q: kind must be read, list or write", o.Name)
		}
		if o.On != "" && !types[o.On] {
			add("operation %q: no record has type %q", o.Name, o.On)
		}
		if o.Kind == "list" && o.On == "" {
			add("operation %q: a list needs \"acts_on\" so we know which records must not appear", o.Name)
		}
		if len(o.Doors()) == 0 {
			add("operation %q: add at least one of web, http or mcp", o.Name)
		}
		for _, call := range []*HTTPCall{o.Web, o.HTTP} {
			if call == nil {
				continue
			}
			call.Method = strings.ToUpper(call.Method)
			if call.Method == "" || !strings.HasPrefix(call.Path, "/") {
				add("operation %q: web and http need a method and a path starting with /", o.Name)
			}
			if o.Kind != "write" && call.Method != "GET" && call.Method != "HEAD" && call.Method != "POST" {
				add("operation %q: %s changes data, so kind must be write", o.Name, call.Method)
			}
		}
		if o.MCP != nil {
			if o.MCP.Tool == "" {
				add("operation %q: mcp needs a tool name", o.Name)
			}
			if p.Target.MCPURL == "" {
				add("operation %q uses mcp but target.mcp_url is not set", o.Name)
			}
		}
		ops[o.Name] = *o
	}
	if len(ops) == 0 {
		add("operations: at least one is required")
	}
	for _, o := range p.Operations {
		if o.Check != "" {
			c, ok := ops[o.Check]
			if !ok || c.Kind != "read" || c.On != o.On {
				add("operation %q: check must name a read operation on the same record type", o.Name)
			}
		}
	}

	for i, r := range p.Permissions {
		where := fmt.Sprintf("permissions[%d]", i+1)
		if len(r.Allow) == 0 || len(r.To) == 0 {
			add("%s: allow and to are required", where)
		}
		for _, x := range r.Allow {
			if !roles[x] {
				add("%s: no identity has the role or group %q, so this rule could never be tested", where, x)
			}
		}
		for _, x := range r.To {
			if _, ok := ops[x]; !ok {
				add("%s: unknown operation %q", where, x)
			}
		}
		switch r.Where {
		case "":
			p.Permissions[i].Where = Same
		case Own, Same, "any":
		default:
			add("%s: where must be own, same-tenant or any", where)
		}
		if r.Except != "" && r.Except != Own {
			add("%s: except can only be own", where)
		}
		if r.Except == Own && r.Where == Own {
			add("%s: where own and except own cancel out", where)
		}
	}
	for i := range p.Workflows {
		wf := &p.Workflows[i]
		where := fmt.Sprintf("workflows[%d]", i+1)
		if wf.Name == "" {
			add("%s: name is required", where)
		}
		if !names[wf.Record] {
			add("%s: record %q is not defined", where, wf.Record)
		}
		if _, ok := ops[wf.Step]; !ok {
			add("%s: step %q is not an operation", where, wf.Step)
		}
		for _, s := range wf.Setup {
			if _, ok := ops[s]; !ok {
				add("%s: setup operation %q is not defined", where, s)
			}
		}
		if wf.As != "" && wf.As != Anonymous {
			if _, ok := people[wf.As]; !ok {
				add("%s: as %q is not one of the identities", where, wf.As)
			}
		}
		switch wf.Expect {
		case "", "refuse":
			wf.Expect = "refuse"
		case "allow":
		default:
			add("%s: expect must be refuse or allow", where)
		}
	}
	for i := range p.Identities {
		id := p.Identities[i]
		if id.Auth == nil {
			continue
		}
		if o := id.Auth.OAuth2; o != nil {
			if o.TokenURL == "" {
				add("identity %q: auth.oauth2 needs a token_url", id.Name)
			}
			if o.Grant != "" && o.Grant != "client_credentials" && o.Grant != "password" {
				add("identity %q: auth.oauth2.grant must be client_credentials or password", id.Name)
			}
			if o.Grant == "password" && (o.Username == "" || o.Password == "") {
				add("identity %q: the password grant needs username and password", id.Name)
			}
		}
		if h := id.Auth.HMAC; h != nil {
			if h.Secret == "" {
				add("identity %q: auth.hmac needs a secret", id.Name)
			}
			if h.Algo != "" && h.Algo != "sha256" && h.Algo != "sha512" {
				add("identity %q: auth.hmac.algo must be sha256 or sha512", id.Name)
			}
		}
	}
	if (p.Target.ClientCert == "") != (p.Target.ClientKey == "") {
		add("target: client_cert and client_key must be given together")
	}
	for i, op := range p.Operations {
		if op.GRPC != nil && (op.GRPC.Service == "" || op.GRPC.Method == "") {
			add("operations[%d] %q: grpc needs service and method", i+1, op.Name)
		}
	}
	for i := range p.Reachability {
		rc := &p.Reachability[i]
		where := fmt.Sprintf("reachability[%d]", i+1)
		if rc.Name == "" {
			add("%s: name is required", where)
		}
		if u, err := url.Parse(rc.URL); err != nil || u.Scheme == "" || u.Host == "" {
			add("%s: url must be an absolute http(s) URL", where)
		}
		if _, ok := people[rc.From]; rc.From != "" && rc.From != Anonymous && !ok {
			add("%s: from %q is not one of the identities", where, rc.From)
		}
		switch rc.Expect {
		case "", "refuse":
			rc.Expect = "refuse"
		case "allow":
		default:
			add("%s: expect must be refuse or allow", where)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("the policy needs fixing:\n  - %s", strings.Join(bad, "\n  - "))
	}
	return nil
}

// People returns every identity, with the anonymous visitor added last.
func (p *Policy) People() []Identity {
	return append(append([]Identity{}, p.Identities...), Identity{Name: Anonymous, Role: Anonymous})
}

func Relation(id Identity, r *Record) string {
	switch {
	case r == nil:
		return NoneRe
	case r.Owner != "" && r.Owner == id.Name:
		return Own
	case id.Tenant != "" && id.Tenant == r.Tenant:
		return Same
	}
	return Other
}

// Decide says whether the policy allows this, and which fields must stay
// hidden if so. Anything no rule allows is refused. When several rules allow
// the same thing, a field is hidden only if every one of them hides it.
func (p *Policy) Decide(id Identity, op string, r *Record) (bool, []string) {
	rel := Relation(id, r)
	allowed := false
	var hide map[string]bool
	for _, rule := range p.Permissions {
		if !allows(rule.Allow, id) || !has(rule.To, op) {
			continue
		}
		if r != nil {
			if rule.Except == Own && rel == Own {
				continue
			}
			if rule.Where == Own && rel != Own || rule.Where == Same && rel == Other {
				continue
			}
		}
		now := map[string]bool{}
		for _, h := range rule.Hide {
			if !allowed || hide[h] {
				now[h] = true
			}
		}
		allowed, hide = true, now
	}
	var out []string
	for h := range hide {
		out = append(out, h)
	}
	sort.Strings(out)
	return allowed, out
}

// allows reports whether a permission's allow list covers this identity, by its
// role or by any of its groups. This is what makes AD/LDAP-group authorization
// test the same way as role-based authorization.
func allows(allow []string, id Identity) bool {
	if has(allow, id.Role) {
		return true
	}
	for _, g := range id.Groups {
		if has(allow, g) {
			return true
		}
	}
	return false
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// Who returns an identity by name, or the anonymous visitor.
func (p *Policy) Who(name string) Identity {
	for _, id := range p.Identities {
		if id.Name == name {
			return id
		}
	}
	return Identity{Name: Anonymous, Role: Anonymous}
}

// Op finds an operation by name.
func (p *Policy) Op(name string) *Operation {
	for i := range p.Operations {
		if p.Operations[i].Name == name {
			return &p.Operations[i]
		}
	}
	return nil
}

// Of returns the records an operation acts on; a single nil if it has none.
func (p *Policy) Of(o Operation) []*Record {
	if o.On == "" {
		return []*Record{nil}
	}
	var out []*Record
	for i := range p.Records {
		if p.Records[i].Type == o.On {
			out = append(out, &p.Records[i])
		}
	}
	return out
}

// Hosted holds the limits that apply when somebody else's policy runs on our
// server: it may not read our environment or reach our internal network.
type Hosted struct {
	NoEnv      bool
	PublicOnly bool
}

// Expand replaces ${NAME} from the environment, unless this policy runs on the
// hosted service, where the environment holds our secrets and not the user's.
func (p *Policy) Expand(s string) (string, error) {
	if p.Hosted.NoEnv && envRe.MatchString(s) {
		return "", fmt.Errorf("${...} variables are not available in hosted scans; paste a short-lived test credential instead, or run the CLI")
	}
	return ExpandEnv(s)
}

// ExpandEnv replaces ${NAME} and reports names that are not set.
func ExpandEnv(s string) (string, error) {
	var missing []string
	out := envRe.ReplaceAllStringFunc(s, func(m string) string {
		n := envRe.FindStringSubmatch(m)[1]
		v, ok := os.LookupEnv(n)
		if !ok || v == "" {
			missing = append(missing, n)
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("set the environment variable %s first", strings.Join(missing, ", "))
	}
	return out, nil
}

var slotRe = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Fill replaces {name} with the record's fields. {tenant} is built in.
func Fill(s string, r *Record, esc func(string) string) (string, error) {
	var missing []string
	out := slotRe.ReplaceAllStringFunc(s, func(m string) string {
		n := m[1 : len(m)-1]
		if r != nil {
			if v, ok := r.Fields[n]; ok {
				return esc(string(v))
			}
			if n == "tenant" {
				return esc(r.Tenant)
			}
		}
		missing = append(missing, n)
		return m
	})
	if len(missing) > 0 {
		who := "this operation has no record"
		if r != nil {
			who = fmt.Sprintf("record %q does not define it under fields", r.Name)
		}
		return "", fmt.Errorf("cannot fill {%s}: %s", strings.Join(missing, "}, {"), who)
	}
	return out, nil
}

// FillAny applies Fill to every piece of text inside a JSON-like value.
func FillAny(v any, r *Record) (any, error) {
	switch t := v.(type) {
	case string:
		return Fill(t, r, func(s string) string { return s })
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			y, err := FillAny(x, r)
			if err != nil {
				return nil, err
			}
			out[k] = y
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			y, err := FillAny(x, r)
			if err != nil {
				return nil, err
			}
			out[i] = y
		}
		return out, nil
	}
	return v, nil
}
