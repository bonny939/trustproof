package door

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bonny939/trustproof/internal/policy"
)

// callGraphQL sends an operation's GraphQL query to the single GraphQL endpoint
// as the given identity. A GraphQL request is an ordinary HTTP POST, so it
// reuses the HTTP machinery; only the verdict differs, because GraphQL reports
// an authorization refusal as HTTP 200 with an "errors" array and null data
// rather than a 403. The engine's canary check still decides a leak: if the
// victim's private marker is in the response, the field-level authorization
// failed, whatever the status line says.
func (c *Client) callGraphQL(ctx context.Context, id policy.Identity, op policy.Operation, r *policy.Record) (*Reply, error) {
	vars, err := policy.FillAny(toAny(op.GraphQL.Variables), r)
	if err != nil {
		return nil, err
	}
	query, err := policy.Fill(op.GraphQL.Query, r, func(s string) string { return s })
	if err != nil {
		query = op.GraphQL.Query // query need not contain slots
	}
	body := map[string]any{"query": query}
	if vars != nil {
		body["variables"] = vars
	}
	call := policy.HTTPCall{Method: "POST", Path: c.gqlPath(), Body: body}
	rep, err := c.callHTTP(ctx, call, c.AuthFor(id.Name), nil)
	if err != nil {
		return nil, err
	}
	rep.Outcome, rep.Why = judgeGraphQL(rep)
	return rep, nil
}

func toAny(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

// judgeGraphQL reads the GraphQL envelope: a response that carries errors and no
// data is a refusal; data with no blocking error is an allow. A non-200 or
// unparseable body is unclear.
func judgeGraphQL(rep *Reply) (Outcome, string) {
	if rep.Status/100 != 2 {
		return Unclear, fmt.Sprintf("the GraphQL endpoint answered %d", rep.Status)
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message    string `json:"message"`
			Extensions struct {
				Category string `json:"category"`
				Code     string `json:"code"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	if json.Unmarshal(rep.Raw, &env) != nil {
		return Unclear, "the GraphQL response was not valid JSON"
	}
	dataEmpty := len(env.Data) == 0 || string(env.Data) == "null" || string(env.Data) == "{}"
	if len(env.Errors) > 0 && dataEmpty {
		return Refused, "the GraphQL query was rejected with an error and returned no data"
	}
	if len(env.Errors) > 0 {
		return OK, "the GraphQL query returned data (with a partial error)"
	}
	return OK, "the GraphQL query returned data"
}

// gqlPath returns the GraphQL endpoint as a path relative to the target base
// URL, so it slots into the same request builder as every other call. An
// absolute graphql_url on the same host has its base stripped; a bare path is
// used as given.
func (c *Client) gqlPath() string {
	g := c.p.Target.GraphQLURL
	base := strings.TrimRight(c.p.Target.BaseURL, "/")
	if strings.HasPrefix(g, base) {
		return g[len(base):]
	}
	if strings.HasPrefix(g, "http://") || strings.HasPrefix(g, "https://") {
		if i := strings.Index(g, "://"); i >= 0 {
			if j := strings.IndexByte(g[i+3:], '/'); j >= 0 {
				return g[i+3+j:]
			}
		}
	}
	return g
}
