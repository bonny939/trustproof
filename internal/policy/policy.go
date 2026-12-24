// Package policy loads and checks the file that says who may do what.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"trustproof/internal/miniyaml"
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
}

type Identity struct {
	Name         string         `json:"name"`
	Tenant       string         `json:"tenant"`
	TenantID     string         `json:"tenant_id"` // concrete value the server would see for this tenant (for tenant-key tests)
	Role         string         `json:"role"`
	Headers      map[string]Str `json:"headers"`
	Login        *Login         `json:"login"`
	BrowserLogin *BrowserLogin  `json:"browser_login"`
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

func Parse(src []byte) (*Policy, error) {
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
		if len(id.Headers) == 0 && id.Login == nil {
			add("identity %q needs headers or a login", id.Name)
		}
		if id.Login != nil && (id.Login.Path == "" || id.Login.TokenField == "") {
			add("identity %q: login needs path and token_field", id.Name)
		}
		people[id.Name] = id
		roles[id.Role] = true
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
				add("%s: no identity has the role %q, so this rule could never be tested", where, x)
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
		if !has(rule.Allow, id.Role) || !has(rule.To, op) {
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
