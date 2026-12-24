package importer

import (
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func TestGraphQLIntrospectionDraftsPolicy(t *testing.T) {
	// A trimmed but real-shaped introspection result: a Query type with an
	// id-taking field (user) and a list field (invoices), and the object types
	// they return with scalar leaves.
	intro := `{"data":{"__schema":{
    "queryType":{"name":"Query"},
    "types":[
      {"kind":"OBJECT","name":"Query","fields":[
        {"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],"type":{"kind":"OBJECT","name":"User","ofType":null}},
        {"name":"invoices","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"Invoice","ofType":null}}},
        {"name":"__schema","args":[],"type":{"kind":"OBJECT","name":"__Schema","ofType":null}}
      ]},
      {"kind":"OBJECT","name":"User","fields":[
        {"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID","ofType":null}},
        {"name":"email","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
        {"name":"manager","args":[],"type":{"kind":"OBJECT","name":"User","ofType":null}}
      ]},
      {"kind":"OBJECT","name":"Invoice","fields":[
        {"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID","ofType":null}},
        {"name":"amount","args":[],"type":{"kind":"SCALAR","name":"Int","ofType":null}}
      ]}
    ]}}}`

	out, err := GraphQL([]byte(intro), "https://api.example.com/graphql")
	if err != nil {
		t.Fatal(err)
	}
	// It must mention both query fields and the endpoint, and skip __schema.
	for _, want := range []string{"query user", "query invoices", "graphql_url", "api.example.com/graphql", "user(id: $id)"} {
		if !strings.Contains(out, want) {
			t.Errorf("draft is missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "__schema") {
		t.Errorf("introspection meta-field leaked into the draft")
	}
	// The draft must be a structurally valid policy once the TODOs are filled.
	filled := strings.NewReplacer(
		"https://staging.example.com ", "https://shop.test ",
		"TODO name of the application", "Example",
		"TODO who gave permission for this test", "owner",
		"fields: { id: TODO }", `fields: { id: "1" }`,
	).Replace(out)
	if _, err := policy.Parse([]byte(filled)); err != nil {
		t.Fatalf("drafted GraphQL policy does not parse: %v", err)
	}
}
