// Package importer drafts a policy from an API description, so nobody starts
// from an empty file. It fills in operations only: who may do what is a
// decision for the application's owner and is never guessed.
package importer

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/bonny939/trustproof/internal/miniyaml"
)

type route struct {
	method, path, name string
	body               bool
}

var param = regexp.MustCompile(`\{([^}/]+?)\??\}`)
var notWord = regexp.MustCompile(`[^A-Za-z0-9_]+`)

// OpenAPI reads an OpenAPI 3 file. JSON always works; YAML works when the file
// keeps to the simple forms.
func OpenAPI(src []byte) (string, error) {
	var tree any
	if err := json.Unmarshal(src, &tree); err != nil {
		t, yerr := miniyaml.Parse(src)
		if yerr != nil {
			return "", fmt.Errorf("could not read this file (%v). Export the description as JSON and try again", yerr)
		}
		tree = t
	}
	doc, _ := tree.(map[string]any)
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("this does not look like an OpenAPI file: it has no paths")
	}
	var out []route
	for p, v := range paths {
		m, _ := v.(map[string]any)
		for method, d := range m {
			switch method {
			case "get", "post", "put", "patch", "delete":
			default:
				continue
			}
			detail, _ := d.(map[string]any)
			name, _ := detail["operationId"].(string)
			_, body := detail["requestBody"]
			out = append(out, route{strings.ToUpper(method), p, name, body})
		}
	}
	base := ""
	if s, _ := doc["servers"].([]any); len(s) > 0 {
		m, _ := s[0].(map[string]any)
		base, _ = m["url"].(string)
	}
	// A server address may carry a path, such as /v1.
	if i := strings.Index(base, "://"); i >= 0 {
		if j := strings.Index(base[i+3:], "/"); j >= 0 {
			base = base[i+3+j:]
		} else {
			base = ""
		}
	}
	base = strings.TrimRight(base, "/")
	for i := range out {
		out[i].path = base + out[i].path
	}
	return draft(out)
}

// Laravel reads the output of: php artisan route:list --json
func Laravel(src []byte) (string, error) {
	var rows []struct {
		Method string `json:"method"`
		URI    string `json:"uri"`
		Name   string `json:"name"`
	}
	src = []byte(strings.TrimPrefix(string(src), "\ufeff"))
	if err := json.Unmarshal(src, &rows); err != nil {
		return "", fmt.Errorf("this is not the output of php artisan route:list --json: %w", err)
	}
	var out []route
	for _, r := range rows {
		uri := "/" + strings.TrimLeft(r.URI, "/")
		if strings.HasPrefix(uri, "/_") || strings.HasPrefix(uri, "/sanctum") || strings.HasPrefix(uri, "/storage") || uri == "/up" {
			continue
		}
		m := strings.Split(r.Method, "|")[0]
		out = append(out, route{m, uri, r.Name, m == "POST" || m == "PUT" || m == "PATCH"})
	}
	return draft(out)
}

func q(s string) string { b, _ := json.Marshal(s); return string(b) }

func draft(routes []route) (string, error) {
	if len(routes) == 0 {
		return "", fmt.Errorf("no routes were found in this file")
	}
	order := map[string]int{"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].path != routes[j].path {
			return routes[i].path < routes[j].path
		}
		return order[routes[i].method] < order[routes[j].method]
	})
	type op struct {
		route
		on, kind string
	}
	var ops []op
	types := map[string]map[string]bool{}
	reads := map[string]string{}
	used := map[string]int{}
	for _, r := range routes {
		o := op{route: r}
		found := param.FindAllStringSubmatchIndex(r.path, -1)
		if len(found) > 0 {
			last := found[len(found)-1]
			o.on = typeOf(r.path[:last[0]])
			if types[o.on] == nil {
				types[o.on] = map[string]bool{}
			}
			i := 0
			o.path = param.ReplaceAllStringFunc(r.path, func(m string) string {
				n := "id"
				if i++; i < len(found) {
					n = strings.Trim(notWord.ReplaceAllString(param.FindStringSubmatch(m)[1], "_"), "_")
				}
				types[o.on][n] = true
				return "{" + n + "}"
			})
		}
		if o.name == "" {
			o.name = strings.ToLower(r.method) + " " + r.path
		}
		if used[o.name]++; used[o.name] > 1 {
			o.name = fmt.Sprintf("%s (%s %d)", o.name, strings.ToLower(r.method), used[o.name])
		}
		o.kind = "write"
		if r.method == "GET" {
			o.kind = "read"
		}
		if o.kind == "read" && strings.HasSuffix(o.path, "{id}") && reads[o.on] == "" {
			reads[o.on] = o.name
		}
		ops = append(ops, o)
	}
	// A plain GET on the address above a record is that record's list.
	for i, o := range ops {
		if o.kind == "read" && o.on == "" {
			if t := typeOf(o.path + "/"); types[t] != nil {
				ops[i].kind, ops[i].on = "list", t
			}
		}
	}

	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Draft made by TrustProof. Finish the lines marked TODO, then run:")
	w("#   trustproof run --policy this-file.yml --plan")
	w("# Rule of the file: whatever is not allowed under permissions must be refused.")
	w("version: 1")
	w("app: TODO name of the application")
	w("environment: staging")
	w("authorized_by: TODO who gave permission for this test")
	w("")
	w("target:")
	w("  base_url: https://staging.example.com  # TODO")
	w("")
	w("# TODO two test users per role, in two different tenants.")
	w("identities:")
	for _, x := range [][3]string{{"admin-a", "tenant-a", "admin"}, {"staff-a", "tenant-a", "staff"}, {"admin-b", "tenant-b", "admin"}, {"staff-b", "tenant-b", "staff"}} {
		w("  - name: %s", x[0])
		w("    tenant: %s", x[1])
		w("    role: %s", x[2])
		w("    headers: { Authorization: \"Bearer ${%s_TOKEN}\" }", strings.ToUpper(strings.ReplaceAll(x[0], "-", "_")))
	}
	w("")
	w("# TODO create these records in staging with the canary text saved inside them.")
	w("records:")
	var names []string
	for t := range types {
		names = append(names, t)
	}
	sort.Strings(names)
	if len(names) == 0 {
		b.Reset()
		return "", fmt.Errorf("none of these routes point at a single record, such as /invoices/{id}")
	}
	for _, t := range names {
		var slots []string
		for s := range types[t] {
			slots = append(slots, s+": TODO")
		}
		sort.Strings(slots)
		for _, x := range []string{"a", "b"} {
			w("  - name: %s", q(t+" of tenant "+x))
			w("    type: %s", q(t))
			w("    tenant: tenant-%s", x)
			w("    owner: admin-%s", x)
			w("    canary: %s", q(strings.ToUpper("CANARY-"+t+"-"+x)+"-7Q4Z"))
			w("    fields: { %s }", strings.Join(slots, ", "))
		}
	}
	w("")
	w("operations:")
	for _, o := range ops {
		w("  - name: %s", q(o.name))
		if o.on != "" {
			w("    acts_on: %s", q(o.on))
		}
		w("    kind: %s", o.kind)
		if o.method == "DELETE" {
			w("    destructive: true")
		}
		if o.kind == "write" && reads[o.on] != "" {
			w("    check: %s", q(reads[o.on]))
		}
		if o.body {
			w("    http:")
			w("      method: %s", o.method)
			w("      path: %s", q(o.path))
			w("      body: {}  # TODO a valid request body")
		} else {
			w("    http: { method: %s, path: %s }", o.method, q(o.path))
		}
	}
	w("")
	w("# TODO who may do what. This example lets admins do everything in their own tenant.")
	w("permissions:")
	w("  - allow: [admin]")
	w("    where: same-tenant")
	w("    to:")
	for _, o := range ops {
		w("      - %s", q(o.name))
	}
	return b.String(), nil
}

// typeOf names the record type after the last fixed part of the address.
func typeOf(before string) string {
	parts := strings.Split(strings.Trim(before, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" && !strings.Contains(parts[i], "{") {
			return parts[i]
		}
	}
	return "record"
}
