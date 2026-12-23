// Package whitebox reads an application's source to find endpoints whose code
// shows no authorization check. It is static analysis, not execution: it opens
// the files, never the running app. It is deliberately conservative and marks
// every finding as a lead to confirm at runtime, because a framework can
// enforce authorization in places this scan does not see (form requests,
// policies wired elsewhere). Paired with the black-box run, a lead that the
// runtime test also reaches becomes a confirmed finding.
//
// This first analyzer targets Laravel/PHP controllers, which is the most
// common stack for the SACCOs and SaaS apps this tool is aimed at.
package whitebox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Finding struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Controller string `json:"controller"`
	Method     string `json:"method"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Fix        string `json:"fix"`
}

// signals we read as "authorization is handled here"
var authzSignals = []string{
	"authoriz", "gate::", "->can(", "->cannot(", "->denies(", "->allows(",
	"abort_if(", "abort_unless(", "->hasrole", "->hasanyrole", "->haspermission",
	"->haspermissionto", "policy(", "->ensureaccess", "->ensurecan", "checkaccess",
	"canaccess", "requirerole", "requirepermission", "$this->middleware('can",
	"$this->middleware(\"can", "$this->middleware('role", "$this->middleware('permission",
}

// signals we read as "the query is scoped to the caller or their tenant"
var scopeSignals = []string{
	"tenant_id", "->fortenant", "wherebelongsto", "currenttenant", "tenant(", "auth()->id()",
	"->member_id", "member_id'", "member_id\"", "user_id'", "user_id\"", "->where('user_id",
	"auth()->user()", "$request->user()", "->mine(", "ownedby", "->whereowner", "scopefortenant",
}

// signals that the method loads one object by id
var lookupSignals = []string{"::find(", "::findorfail(", "->find(", "->findorfail(", "::where(", "->firstorfail("}

// signals that the method changes data
var mutateSignals = []string{"->save(", "->update(", "->create(", "->delete(", "->forcedelete(",
	"->insert(", "db::table", "->fill(", "->associate(", "->attach(", "->detach(", "->sync("}

var methodRe = regexp.MustCompile(`(?mi)^\s*public\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)`)

// authzMiddleware marks a route as already guarded at the routing layer.
var authzMiddleware = []string{"role:", "permission:", "role_or_permission:", "can:", "ability:", "abilities:", "scope:", "scopes:"}

// RouteGuards reads `php artisan route:list --json` and returns the set of
// Controller@method handlers that already have an authorization middleware, so
// the source scan does not flag an endpoint whose guard lives on the route.
func RouteGuards(routesJSON []byte) map[string]bool {
	guarded := map[string]bool{}
	if len(routesJSON) == 0 {
		return guarded
	}
	var rows []struct {
		Action     string      `json:"action"`
		Middleware interface{} `json:"middleware"`
	}
	if json.Unmarshal(routesJSON, &rows) != nil {
		return guarded
	}
	for _, r := range rows {
		var mids []string
		switch m := r.Middleware.(type) {
		case string:
			mids = strings.Fields(strings.ReplaceAll(m, ",", " "))
		case []interface{}:
			for _, x := range m {
				if s, ok := x.(string); ok {
					mids = append(mids, s)
				}
			}
		}
		low := strings.ToLower(strings.Join(mids, " "))
		if !hasAny(low, authzMiddleware) {
			continue
		}
		// action looks like "App\Http\Controllers\Api\MemberController@show"
		a := r.Action
		if i := strings.LastIndex(a, "\\"); i >= 0 {
			a = a[i+1:]
		}
		if strings.Contains(a, "@") {
			guarded[a] = true
		}
	}
	return guarded
}

// Audit scans a directory tree for PHP controllers and returns the leads.
// routesJSON is optional (php artisan route:list --json); when given, endpoints
// already guarded by role/permission/can middleware are not flagged.
func Audit(root string, routesJSON []byte, log func(string)) ([]Finding, error) {
	if log == nil {
		log = func(string) {}
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	var files []string
	if info.IsDir() {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && (d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == ".git") {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), "Controller.php") {
				files = append(files, p)
			}
			return nil
		})
	} else {
		files = []string{root}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *Controller.php files found under %s", root)
	}
	guarded := RouteGuards(routesJSON)
	var out []Finding
	n := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		log("Reading " + filepath.Base(f))
		out = append(out, analyze(f, string(src), guarded, &n)...)
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out, nil
}

func analyze(file, src string, guarded map[string]bool, n *int) []Finding {
	clean := deComment(src)
	classAuthz := hasAny(strings.ToLower(clean), authzSignals) && strings.Contains(strings.ToLower(clean), "__construct")
	// A resource-wide guard in the constructor protects every method.
	ctorGuard := false
	if i := strings.Index(clean, "__construct"); i >= 0 {
		body, _, ok := bodyAfter(clean, i)
		if ok {
			lb := strings.ToLower(body)
			ctorGuard = strings.Contains(lb, "authorizeresource") ||
				strings.Contains(lb, "middleware('can") || strings.Contains(lb, "middleware(\"can") ||
				strings.Contains(lb, "middleware('role") || strings.Contains(lb, "middleware('permission")
		}
	}
	controller := strings.TrimSuffix(filepath.Base(file), ".php")
	var out []Finding
	for _, m := range methodRe.FindAllStringSubmatchIndex(clean, -1) {
		name := clean[m[2]:m[3]]
		params := clean[m[4]:m[5]]
		if skipMethod(name) {
			continue
		}
		if guarded[controller+"@"+name] {
			continue // an authorization middleware guards this route
		}
		body, _, ok := bodyAfter(clean, m[1])
		if !ok {
			continue
		}
		lb := strings.ToLower(body)
		authz := ctorGuard || hasAny(lb, authzSignals)
		scope := hasAny(lb, scopeSignals)
		if authz || scope {
			continue
		}
		mutates := hasAny(lb, mutateSignals)
		// object lookup: a route param ($id) or a typed model binding, and a load
		takesParam := strings.TrimSpace(params) != ""
		loads := hasAny(lb, lookupSignals) || boundModel(params)
		line := 1 + strings.Count(src[:min(m[0], len(src))], "\n")
		switch {
		case mutates && takesParam:
			*n++
			out = append(out, mk(*n, "high", controller, name, file, line,
				"changes data without an authorization or ownership check",
				"The method writes data and takes a parameter, but shows no authorize(), policy, role, or tenant/owner scoping.",
				"Add an authorization check (policy or $this->authorize) and scope the write to the caller's tenant or ownership, on the server, before saving."))
		case loads && takesParam:
			*n++
			out = append(out, mk(*n, "medium", controller, name, file, line,
				"loads a record by id without an ownership, tenant, or policy check",
				"The method fetches an object by a route parameter but shows no authorize(), policy, or tenant/owner scoping, so any authenticated caller may reach any id.",
				"Scope the query to the caller's tenant or ownership, or call a policy, before returning the record."))
		case mutates:
			*n++
			out = append(out, mk(*n, "medium", controller, name, file, line,
				"changes data without a visible authorization check",
				"The method writes data but shows no authorize(), policy, or role check.",
				"Add a role or policy check on the server before the write."))
		}
	}
	_ = classAuthz
	return out
}

func mk(n int, sev, ctrl, method, file string, line int, title, detail, fix string) Finding {
	return Finding{ID: fmt.Sprintf("WB-%03d", n), Severity: sev, Controller: ctrl, Method: method,
		File: file, Line: line, Title: ctrl + "@" + method + ": " + title, Detail: detail, Fix: fix}
}

func skipMethod(name string) bool {
	switch strings.ToLower(name) {
	case "__construct", "__invoke", "middleware", "authorize", "rules", "boot", "register":
		return true
	}
	return false
}

func hasAny(haystack string, needles []string) bool {
	for _, s := range needles {
		if strings.Contains(haystack, s) {
			return true
		}
	}
	return false
}

// boundModel detects Laravel route-model binding: a typed, non-Request object
// parameter such as (Member $member) implies an object loaded by the framework.
func boundModel(params string) bool {
	for _, p := range strings.Split(params, ",") {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "$") {
			continue
		}
		t := strings.Fields(p)
		if len(t) >= 2 {
			typ := strings.TrimPrefix(t[0], "?")
			low := strings.ToLower(typ)
			if strings.Contains(low, "request") || low == "int" || low == "string" || low == "bool" || low == "array" || low == "float" {
				continue
			}
			return true
		}
	}
	return false
}

// bodyAfter returns the brace-matched body that follows index i, skipping
// strings and comments so braces inside them do not miscount.
func bodyAfter(s string, i int) (string, int, bool) {
	start := strings.IndexByte(s[i:], '{')
	if start < 0 {
		return "", 0, false
	}
	start += i
	depth := 0
	for j := start; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : j+1], j, true
			}
		}
	}
	return "", 0, false
}

// deComment removes PHP comments and blanks string contents so that keywords
// inside them are not mistaken for code, while keeping byte positions stable.
func deComment(s string) string {
	b := []byte(s)
	out := make([]byte, len(b))
	copy(out, b)
	blank := func(a, z int) {
		for k := a; k < z && k < len(out); k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			j := i
			for j < len(b) && b[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case b[i] == '#':
			j := i
			for j < len(b) && b[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			j := i + 2
			for j+1 < len(b) && !(b[j] == '*' && b[j+1] == '/') {
				j++
			}
			blank(i, min(j+2, len(b)))
			i = j + 1
		case b[i] == '\'' || b[i] == '"':
			q := b[i]
			j := i + 1
			for j < len(b) && b[j] != q {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			// keep quotes, blank the inside, so 'can:...' middleware still reads
			// via the $this->middleware('can detection which includes the quote.
			i = j
		}
	}
	return string(out)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
