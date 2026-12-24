// Package bypass turns a correctly-refused request into a battery of follow-up
// attempts that try to defeat the control anyway. A refusal is not proof that
// authorization is enforced: many frameworks guard one HTTP method, one path
// spelling, or one parameter shape and miss the rest. These transforms are the
// documented ways attackers turn a 403 into a 200 (OWASP WSTG verb tampering
// and HTTP parameter pollution; the widely published IDOR-bypass vectors:
// method flipping, path/extension tricks, duplicate parameters, URL-override
// headers, and path-traversal secondary context). TrustProof runs them only
// after the front-door check already held, and reports any that get through.
package bypass

import (
	"fmt"
	"strings"

	"github.com/bonny939/trustproof/internal/policy"
)

// Attempt is one transformed request to try as the attacker identity.
type Attempt struct {
	Technique string            // short slug, e.g. "method-flip:PUT"
	Explain   string            // what weakness it probes
	Method    string            // HTTP method
	Path      string            // path relative to the target base URL
	Body      any               // optional JSON body
	Headers   map[string]string // extra headers beyond the attacker's auth
}

// Variants builds the bypass attempts for a read-style HTTP operation against
// victim record r. ownID, when non-empty, is an identifier of a record the
// attacker legitimately owns; it unlocks the traversal and URL-override
// transforms, which need a path the attacker is allowed to reach.
func Variants(op policy.Operation, r *policy.Record, ownID string) []Attempt {
	if op.HTTP == nil {
		return nil
	}
	victim, err := policy.Fill(op.HTTP.Path, r, func(s string) string { return s })
	if err != nil || !strings.Contains(victim, "/") {
		return nil
	}
	base := strings.ToUpper(op.HTTP.Method)
	if base == "" {
		base = "GET"
	}
	var out []Attempt

	// 1. HTTP method flipping: a guard on GET may not cover other verbs.
	for _, m := range []string{"POST", "PUT", "PATCH", "HEAD", "OPTIONS", "DELETE"} {
		if m == base || (m == "DELETE" && op.Kind != "read") {
			continue
		}
		out = append(out, Attempt{"method-flip:" + m, "a guard on " + base + " may not cover " + m, m, victim, nil, nil})
	}

	// 2. Trailing static-extension swap: /x/123 vs /x/123.json, some routers
	//    map an unguarded static handler over the guarded one.
	for _, ext := range []string{".json", ".xml", ";.json"} {
		out = append(out, Attempt{"extension:" + ext, "an extension may route to an unguarded handler", base, victim + ext, nil, nil})
	}

	// 3. Trailing slash and case variation: path normalization gaps.
	out = append(out, Attempt{"trailing-slash", "a trailing slash may skip a path-exact guard", base, victim + "/", nil, nil})
	if up := upperLastSegment(victim); up != victim {
		out = append(out, Attempt{"path-case", "a case-sensitive guard may miss an upper-case path", base, up, nil, nil})
	}

	// 4. HTTP parameter pollution: a duplicate id as a query parameter, both
	//    orders, in case the router reads the query over the path.
	if id := recordID(r); id != "" {
		sep := "?"
		if strings.Contains(victim, "?") {
			sep = "&"
		}
		out = append(out, Attempt{"param-pollution", "a duplicate id parameter may be read instead of the path", base, victim + sep + "id=" + id, nil, nil})
		// 4a. Array-wrapped id: many frameworks coerce id[]=N to N while a
		//     string guard on the scalar id is skipped (PHP, Rails, Express).
		out = append(out, Attempt{"param-array-wrap", "an array-wrapped id may skip a scalar ownership guard", base, victim + sep + "id[]=" + id, nil, nil})
	}

	// 5. Wildcard and boundary ids in the path: a handler that treats the id as
	//    a filter rather than a lookup may return every record, the victim's
	//    included. Detection is the victim's canary coming back, so a wildcard
	//    that leaks it is a real finding, not noise.
	if id := recordID(r); id != "" {
		for _, w := range []string{"*", "%25", "0", "null"} {
			wild := replaceLast(victim, id, w)
			if wild != victim {
				out = append(out, Attempt{"wildcard-id:" + w, "the id may be treated as a filter, returning records the caller does not own", base, wild, nil, nil})
			}
		}
	}

	// 6. JSON type juggling on the id, sent in the body of a POST search: a
	//    numeric id compared loosely (==, not ===) can be matched by a string,
	//    a one-element array, or an object with an operator the ORM trusts.
	if id := recordID(r); id != "" && isNumeric(id) {
		for _, j := range []any{id, []any{id}, map[string]any{"$ne": nil}} {
			out = append(out, Attempt{"type-juggle", "a loosely-compared id may match a differently-typed value (NoSQL/ORM injection)", "POST", victim, map[string]any{"id": j}, nil})
		}
	}

	// 5. Transforms that need a path the attacker may reach (their own record).
	if ownID != "" && recordID(r) != "" {
		ownPath := replaceLast(victim, recordID(r), ownID)
		vid := recordID(r)
		for _, sep := range []string{"/../", "/%2e%2e/", "/..%2f"} {
			out = append(out, Attempt{"path-traversal", "secondary-context traversal from an allowed path", base, ownPath + sep + vid, nil, nil})
		}
		for _, hdr := range []string{"X-Original-URL", "X-Rewrite-URL"} {
			out = append(out, Attempt{"url-override:" + hdr, "a URL-override header may bypass the front controller's guard", base, ownPath, nil, map[string]string{hdr: victim}})
		}
	}
	return out
}

// replaceLast swaps the last occurrence, because a short id such as 1 can also
// appear earlier in the path, for example in /api/v1/.
func replaceLast(s, old, with string) string {
	i := strings.LastIndex(s, old)
	if old == "" || i < 0 {
		return s
	}
	return s[:i] + with + s[i+len(old):]
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func recordID(r *policy.Record) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Fields["id"]; ok {
		return strings.TrimSpace(trim(v))
	}
	return ""
}

func trim(v any) string {
	switch x := v.(type) {
	case string:
		return x
	default:
		return strings.Trim(strings.TrimSpace(fmt.Sprint(x)), `"`)
	}
}

func upperLastSegment(p string) string {
	path, q, has := strings.Cut(p, "?")
	i := strings.LastIndex(path, "/")
	if i < 0 || i == len(path)-1 {
		return p
	}
	up := path[:i+1] + strings.ToUpper(path[i+1:])
	if has {
		up += "?" + q
	}
	return up
}
