package bypass

import (
	"strings"

	"github.com/bonny939/trustproof/internal/policy"
)

// TenantVariants builds tenant-key spoofing attempts (CWE-639: authorization
// bypass through a user-controlled key). Where a request is refused outright,
// the server appears to scope by session. But many multi-tenant apps scope by
// a client-supplied value instead, such as an X-Tenant-ID header, a tenant_id
// query parameter, or a tenant field in the body. If so, an attacker keeps
// their own valid credentials and simply names the victim's tenant. This is the
// tenant-isolation failure behind most multi-tenant SaaS breaches, and it is
// invisible to scanners that test one identity at a time: the request is
// authenticated, the response is a normal 200, and only the private marker it
// returns gives it away.
//
// victimTenantID is the value the server would recognise for the victim's
// tenant; key and in (header|query|body) say where to place it. The attacker's
// own auth headers are supplied by the caller and merged on top.
func TenantVariants(op policy.Operation, victim *policy.Record, key, in, victimTenantID string) []Attempt {
	if op.HTTP == nil || key == "" || victimTenantID == "" {
		return nil
	}
	path, err := policy.Fill(op.HTTP.Path, victim, func(s string) string { return s })
	if err != nil || !strings.Contains(path, "/") {
		return nil
	}
	method := strings.ToUpper(op.HTTP.Method)
	if method == "" {
		method = "GET"
	}
	explain := "the server scoped data by the client-supplied " + key + " instead of the session (CWE-639)"
	tech := "tenant-key-spoof:" + key
	switch strings.ToLower(in) {
	case "query":
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return []Attempt{{tech, explain, method, path + sep + key + "=" + victimTenantID, nil, nil}}
	case "body":
		return []Attempt{{tech, explain, method, path, map[string]any{key: victimTenantID}, nil}}
	default: // header
		return []Attempt{{tech, explain, method, path, nil, map[string]string{key: victimTenantID}}}
	}
}
