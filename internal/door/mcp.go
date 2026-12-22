package door

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"trustproof/internal/policy"
)

// Two protocol generations are in use. Since 2026-07-28 every request stands
// alone; before that a client had to open a session first. We try the current
// form and fall back to the older one.
const (
	mcpNow = "2026-07-28"
	mcpOld = "2025-11-25"
)

type mcpState struct {
	legacy  bool
	session string
	version string
	tools   map[string]bool // nil when the list could not be read
	refused *Reply          // set when the server turned this identity away
}

var clientInfo = map[string]any{"name": "TrustProof", "version": "1"}

// readEvents collects events until one carries a JSON-RPC answer.
func readEvents(r io.Reader) ([]byte, bool, error) {
	br := bufio.NewReader(io.LimitReader(r, maxBody+1))
	var data []string
	total := 0
	for {
		l, err := br.ReadString('\n')
		total += len(l)
		if total > maxBody {
			return nil, true, nil
		}
		l = strings.TrimRight(l, "\r\n")
		if strings.HasPrefix(l, "data:") {
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(l, "data:"), " "))
		}
		if l == "" || err != nil {
			if len(data) > 0 {
				msg := []byte(strings.Join(data, "\n"))
				data = nil
				if m, ok := parseJSON(msg).(map[string]any); ok && (m["result"] != nil || m["error"] != nil) {
					return msg, false, nil
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil, false, errors.New("the stream ended before an answer arrived")
		}
		if err != nil {
			return nil, false, err
		}
	}
}

func (c *Client) rpc(ctx context.Context, id policy.Identity, st *mcpState, method, name string, params map[string]any, notify bool) (*Reply, error) {
	h := map[string]string{}
	for k, v := range c.auth[id.Name] {
		h[k] = v
	}
	h["Accept"] = "application/json, text/event-stream"
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if !notify {
		c.id++
		msg["id"] = c.id
	}
	if st.legacy {
		if st.version != "" {
			h["MCP-Protocol-Version"] = st.version
		}
		if st.session != "" {
			h["Mcp-Session-Id"] = st.session
		}
	} else {
		h["MCP-Protocol-Version"] = mcpNow
		h["Mcp-Method"] = method
		if name != "" {
			h["Mcp-Name"] = name
		}
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    mcpNow,
			"io.modelcontextprotocol/clientInfo":         clientInfo,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
	}
	msg["params"] = params
	return c.send(ctx, "POST", c.p.Target.MCPURL, msg, h)
}

func turnedAway(r *Reply) bool { return r.Status == 401 || r.Status == 403 }

// open works out how to talk to the server as this identity.
func (c *Client) open(ctx context.Context, id policy.Identity) (*mcpState, error) {
	if st := c.mcp[id.Name]; st != nil {
		return st, nil
	}
	st := &mcpState{}
	r, err := c.rpc(ctx, id, st, "tools/list", "", map[string]any{}, false)
	if err != nil {
		return nil, err
	}
	if !turnedAway(r) && result(r) == nil {
		st.legacy = true
		r, err = c.rpc(ctx, id, st, "initialize", "", map[string]any{
			"protocolVersion": mcpOld, "capabilities": map[string]any{}, "clientInfo": clientInfo}, false)
		if err != nil {
			return nil, err
		}
		if !turnedAway(r) {
			res := result(r)
			if res == nil {
				return nil, fmt.Errorf("the MCP server at %s did not answer as an MCP server (status %d)", c.p.Target.MCPURL, r.Status)
			}
			st.version, _ = res["protocolVersion"].(string)
			st.session = r.Headers["Mcp-Session-Id"]
			if st.session != "" {
				c.secret(st.session)
			}
			if _, err = c.rpc(ctx, id, st, "notifications/initialized", "", map[string]any{}, true); err != nil {
				return nil, err
			}
			if r, err = c.rpc(ctx, id, st, "tools/list", "", map[string]any{}, false); err != nil {
				return nil, err
			}
		}
	}
	if turnedAway(r) {
		st.refused = r
	} else if err := c.readTools(ctx, id, st, r); err != nil {
		return nil, err
	}
	c.mcp[id.Name] = st
	return st, nil
}

func (c *Client) readTools(ctx context.Context, id policy.Identity, st *mcpState, r *Reply) error {
	for page := 0; page < 50; page++ {
		res := result(r)
		list, ok := res["tools"].([]any)
		if !ok {
			st.tools = nil
			return nil
		}
		if st.tools == nil {
			st.tools = map[string]bool{}
		}
		for _, t := range list {
			if m, ok := t.(map[string]any); ok {
				if n, ok := m["name"].(string); ok {
					st.tools[n] = true
				}
			}
		}
		next, _ := res["nextCursor"].(string)
		if next == "" {
			return nil
		}
		var err error
		if r, err = c.rpc(ctx, id, st, "tools/list", "", map[string]any{"cursor": next}, false); err != nil {
			return err
		}
	}
	return nil
}

func result(r *Reply) map[string]any {
	m, _ := r.JSON.(map[string]any)
	res, _ := m["result"].(map[string]any)
	return res
}

func (c *Client) callTool(ctx context.Context, id policy.Identity, op policy.Operation, rec *policy.Record) (*Reply, error) {
	st, err := c.open(ctx, id)
	if err != nil {
		return nil, err
	}
	if st.refused != nil {
		r := *st.refused
		r.Outcome, r.Why = Refused, fmt.Sprintf("the agent server turned this user away with %d", r.Status)
		return &r, nil
	}
	args := map[string]any{}
	if op.MCP.Args != nil {
		x, err := policy.FillAny(map[string]any(op.MCP.Args), rec)
		if err != nil {
			return nil, err
		}
		args = x.(map[string]any)
	}
	// The tool is called even when it is missing from this user's list:
	// hiding a tool is not the same as refusing it.
	r, err := c.rpc(ctx, id, st, "tools/call", op.MCP.Tool, map[string]any{"name": op.MCP.Tool, "arguments": args}, false)
	if err != nil {
		return nil, err
	}
	judgeTool(r)
	if r.Outcome == Refused && st.tools != nil && !st.tools[op.MCP.Tool] {
		r.Why += "; the tool is also not listed for this user"
	}
	return r, nil
}

func judgeTool(r *Reply) {
	env, _ := r.JSON.(map[string]any)
	if turnedAway(r) {
		r.Outcome, r.Why = Refused, fmt.Sprintf("refused with %d", r.Status)
		return
	}
	if e, ok := env["error"].(map[string]any); ok {
		code := fmt.Sprint(e["code"])
		switch code {
		case "-32603", "-32601", "-32700", "-32600", "-32020", "-32021", "-32022":
			r.Outcome, r.Why = Unclear, "the tool call failed with protocol error "+code+", which is not the same as refusing"
		default:
			r.Outcome, r.Why = Refused, "the tool answered with error "+code
		}
		return
	}
	res := result(r)
	if res == nil {
		r.Outcome, r.Why = Unclear, fmt.Sprintf("the agent server gave no usable answer (status %d)", r.Status)
		return
	}
	// Judge the content the agent would see, not the protocol envelope.
	r.JSON = toolContent(res)
	if t, _ := res["resultType"].(string); t != "" && t != "complete" {
		r.Outcome, r.Why = Unclear, "the tool asked for more input before acting"
		return
	}
	if bad, _ := res["isError"].(bool); bad {
		r.Outcome, r.Why = Refused, "the tool reported an error instead of acting"
		return
	}
	r.Outcome, r.Why = OK, "the tool ran"
}

func toolContent(res map[string]any) any {
	if v := res["structuredContent"]; v != nil {
		return v
	}
	list, _ := res["content"].([]any)
	var parts []any
	for _, x := range list {
		m, _ := x.(map[string]any)
		if t, ok := m["text"].(string); ok {
			dec := json.NewDecoder(bytes.NewReader([]byte(t)))
			dec.UseNumber()
			var v any
			if dec.Decode(&v) == nil {
				parts = append(parts, v)
			} else {
				parts = append(parts, t)
			}
		} else {
			parts = append(parts, x)
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return parts
}
