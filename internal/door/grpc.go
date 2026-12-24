package door

import (
	"context"
	"strings"

	"github.com/bonny939/trustproof/internal/policy"
)

// callGRPC tests a gRPC service over the Connect / gRPC-Web JSON protocol: a
// unary POST to /<service>/<method> with a JSON message body. It needs no .proto
// file and is judged exactly like a REST call (the victim's canary coming back
// in the response is a leak). It covers services fronted by grpc-gateway,
// Connect, or gRPC-Web; it does not attempt binary protobuf framing.
func (c *Client) callGRPC(ctx context.Context, id policy.Identity, op policy.Operation, r *policy.Record) (*Reply, error) {
	g := op.GRPC
	path := "/" + strings.Trim(g.Service, "/") + "/" + g.Method
	call := policy.HTTPCall{
		Method: "POST",
		Path:   path,
		Body:   map[string]any(g.Message),
		Headers: map[string]policy.Str{
			"Content-Type":             "application/json",
			"Connect-Protocol-Version": "1",
		},
	}
	if call.Body == nil {
		call.Body = map[string]any{}
	}
	return c.callHTTP(ctx, call, c.AuthFor(id.Name), r)
}
