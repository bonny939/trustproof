package importer

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// GraphQL drafts a policy from a GraphQL introspection result. GraphQL has one
// endpoint, so authorization is tested exactly like REST: every identity runs
// each query and a leak is a victim's canary coming back. This turns the schema
// into one read operation per top-level Query field, selecting that field's
// scalar leaves, with a single-record {id} query where the field takes an id.
func GraphQL(introspection []byte, endpoint string) (string, error) {
	var top struct {
		Data struct {
			Schema gqlSchema `json:"__schema"`
		} `json:"data"`
		Schema *gqlSchema `json:"__schema"`
	}
	if err := json.Unmarshal(introspection, &top); err != nil {
		return "", fmt.Errorf("this is not a GraphQL introspection response: %w", err)
	}
	schema := top.Data.Schema
	if top.Schema != nil && len(top.Schema.Types) > 0 {
		schema = *top.Schema
	}
	if schema.QueryType.Name == "" || len(schema.Types) == 0 {
		return "", fmt.Errorf("the introspection result has no schema; send the standard introspection query to the endpoint")
	}
	byName := map[string]gqlType{}
	for _, t := range schema.Types {
		byName[t.Name] = t
	}
	query, ok := byName[schema.QueryType.Name]
	if !ok {
		return "", fmt.Errorf("the Query type %q was not in the schema", schema.QueryType.Name)
	}

	type gop struct {
		name, on, kind, q string
		vars              bool
	}
	var ops []gop
	for _, f := range query.Fields {
		if strings.HasPrefix(f.Name, "__") {
			continue
		}
		retKind, retName := base(f.Type)
		obj, isObj := byName[retName]
		if !isObj || (obj.Kind != "OBJECT" && obj.Kind != "INTERFACE") {
			continue // only fields returning objects carry records worth checking
		}
		leaves := scalarLeaves(obj)
		if leaves == "" {
			leaves = "__typename"
		}
		idArg := ""
		for _, a := range f.Args {
			_, an := base(a.Type)
			if an == "ID" || strings.EqualFold(a.Name, "id") || strings.HasSuffix(a.Name, "Id") || strings.HasSuffix(a.Name, "_id") {
				idArg = a.Name
				break
			}
		}
		on := strings.ToLower(retName)
		o := gop{on: on}
		if idArg != "" {
			o.name = "query " + f.Name
			o.kind = "read"
			o.vars = true
			o.q = fmt.Sprintf("query($id: ID!){ %s(%s: $id){ %s } }", f.Name, idArg, leaves)
		} else {
			o.name = "query " + f.Name
			o.kind = "list"
			if retKind == "LIST" {
				o.q = fmt.Sprintf("query{ %s { %s } }", f.Name, leaves)
			} else {
				o.q = fmt.Sprintf("query{ %s { %s } }", f.Name, leaves)
			}
		}
		ops = append(ops, gop{o.name, o.on, o.kind, o.q, o.vars})
	}
	if len(ops) == 0 {
		return "", fmt.Errorf("no top-level Query fields returning objects were found to test")
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].name < ops[j].name })

	types := map[string]bool{}
	for _, o := range ops {
		types[o.on] = true
	}
	var typeNames []string
	for t := range types {
		typeNames = append(typeNames, t)
	}
	sort.Strings(typeNames)

	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Draft made by TrustProof from GraphQL introspection. Finish the TODO lines, then:")
	w("#   trustproof run --policy this-file.yml --plan")
	w("# Rule of the file: whatever is not allowed under permissions must be refused.")
	w("version: 1")
	w("app: TODO name of the application")
	w("environment: staging")
	w("authorized_by: TODO who gave permission for this test")
	w("")
	w("target:")
	w("  base_url: https://staging.example.com  # TODO the app's base URL")
	w("  graphql_url: %s", q(endpoint))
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
	for _, t := range typeNames {
		for _, x := range []string{"a", "b"} {
			w("  - name: %s", q(t+" of tenant "+x))
			w("    type: %s", q(t))
			w("    tenant: tenant-%s", x)
			w("    owner: admin-%s", x)
			w("    canary: %s", q(strings.ToUpper("CANARY-"+t+"-"+x)+"-7Q4Z"))
			w("    fields: { id: TODO }")
		}
	}
	w("")
	w("operations:")
	for _, o := range ops {
		w("  - name: %s", q(o.name))
		w("    acts_on: %s", q(o.on))
		w("    kind: %s", o.kind)
		w("    graphql:")
		w("      query: %s", q(o.q))
		if o.vars {
			w("      variables: { id: \"{id}\" }")
		}
	}
	w("")
	w("# TODO who may do what. This example lets admins read in their own tenant.")
	w("permissions:")
	w("  - allow: [admin]")
	w("    where: same-tenant")
	w("    to:")
	for _, o := range ops {
		w("      - %s", q(o.name))
	}
	return b.String(), nil
}

// scalarLeaves returns a space-separated selection of an object's scalar and
// enum fields (up to 8), which is what a GraphQL selection set needs.
func scalarLeaves(t gqlType) string {
	var out []string
	for _, f := range t.Fields {
		k, _ := base(f.Type)
		if k == "SCALAR" || k == "ENUM" {
			out = append(out, f.Name)
		}
		if len(out) >= 8 {
			break
		}
	}
	return strings.Join(out, " ")
}

// base unwraps NON_NULL and LIST wrappers to the underlying kind and name.
// It reports the outermost non-NON_NULL kind (so a list is seen as LIST) and
// the innermost named type.
func base(t gqlTypeRef) (kind, name string) {
	outer := ""
	cur := &t
	for cur != nil {
		if cur.Kind != "NON_NULL" && outer == "" {
			outer = cur.Kind
		}
		if cur.Name != "" {
			name = cur.Name
		}
		cur = cur.OfType
	}
	return outer, name
}

type gqlSchema struct {
	QueryType struct {
		Name string `json:"name"`
	} `json:"queryType"`
	Types []gqlType `json:"types"`
}

type gqlType struct {
	Kind   string     `json:"kind"`
	Name   string     `json:"name"`
	Fields []gqlField `json:"fields"`
}

type gqlField struct {
	Name string     `json:"name"`
	Args []gqlArg   `json:"args"`
	Type gqlTypeRef `json:"type"`
}

type gqlArg struct {
	Name string     `json:"name"`
	Type gqlTypeRef `json:"type"`
}

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}
