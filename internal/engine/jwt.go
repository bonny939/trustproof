package engine

import (
	"context"
	"strings"

	"github.com/bonny939/trustproof/internal/jwt"
	"github.com/bonny939/trustproof/internal/policy"
)

// runJWT tests whether the server actually verifies JWT bearer tokens. For each
// identity whose token is a JWT, it finds a read the identity is allowed to make
// (so the real token returns 2xx — the control), confirms the endpoint truly
// depends on the bearer (no token -> not 2xx), then replays the request with a
// forged token: alg:none and a stripped signature. A forged token that is
// accepted means the signature is not checked and an attacker can mint any
// identity. A corrupted-signature token is the negative control. All requests
// are read-only.
func (x *runner) runJWT(ctx context.Context) {
	for _, id := range x.p.People() {
		x.c.Fresh(ctx, id.Name)
		auth := x.c.AuthFor(id.Name)
		token, hdr := bearer(auth)
		if token == "" || !jwt.IsJWT(token) {
			continue
		}
		op, rec, ok := x.jwtProbe(id)
		if !ok {
			continue
		}
		path, err := policy.Fill(op.HTTP.Path, rec, func(s string) string { return s })
		if err != nil {
			continue
		}
		send := func(tok string) int {
			a := withBearer(auth, hdr, tok)
			rep, err := x.c.Raw(ctx, op.HTTP.Method, path, nil, a, nil)
			if err != nil || rep == nil {
				return 0
			}
			return rep.Status
		}
		// control: the real token must work
		if !ok2xx(send(token)) {
			continue
		}
		// the endpoint must actually depend on the bearer
		noAuth := withoutBearer(auth, hdr)
		repNA, err := x.c.Raw(ctx, op.HTTP.Method, path, nil, noAuth, nil)
		if err != nil || repNA == nil || ok2xx(repNA.Status) {
			continue // not bearer-gated (cookie/session), skip to avoid false positives
		}
		corrupt := send(jwt.Corrupted(token))
		none := send(jwt.AlgNone(token, "none"))
		stripped := send(jwt.Stripped(token))

		var tech, note string
		switch {
		case ok2xx(none):
			tech, note = "jwt:alg-none", "a token with alg set to none was accepted"
		case ok2xx(stripped):
			tech, note = "jwt:unsigned", "a token with its signature removed was accepted"
		default:
			continue // held
		}
		// a server that also accepts a corrupted signature isn't bearer-verifying
		// at all; still report, but say so.
		if ok2xx(corrupt) {
			note += " (the server also accepted a corrupted signature — it is not verifying the token at all)"
		} else {
			note += ", while a corrupted-signature token was rejected — the server trusts unsigned tokens"
		}
		x.recordJWT(op, id, rec, tech, note)
	}
}

func (x *runner) jwtProbe(id policy.Identity) (*policy.Operation, *policy.Record, bool) {
	for i := range x.p.Operations {
		op := &x.p.Operations[i]
		if op.Kind != "read" || op.HTTP == nil {
			continue
		}
		for j := range x.p.Records {
			r := &x.p.Records[j]
			if ok, _ := x.p.Decide(id, op.Name, r); ok {
				return op, r, true
			}
		}
	}
	return nil, nil, false
}

func (x *runner) recordJWT(op *policy.Operation, id policy.Identity, r *policy.Record, tech, note string) {
	t := &Test{Door: "api", Operation: op.Name, Kind: op.Kind, Identity: id.Name, Role: id.Role,
		Tenant: id.Tenant, Record: r.Name, Relation: policy.Relation(id, r), Expected: "verify",
		Technique: tech}
	breach(t, "use", "the server does not verify JWT signatures: "+note+
		". An attacker can forge a token for any user or role (OWASP API2:2023, broken authentication)", nil)
	x.tests = append(x.tests, t)
}

// bearer returns the token and the header name that carried it.
func bearer(auth map[string]string) (token, header string) {
	for k, v := range auth {
		if strings.EqualFold(k, "Authorization") && strings.HasPrefix(v, "Bearer ") {
			return strings.TrimPrefix(v, "Bearer "), k
		}
	}
	return "", ""
}

func withBearer(auth map[string]string, header, tok string) map[string]string {
	out := map[string]string{}
	for k, v := range auth {
		out[k] = v
	}
	out[header] = "Bearer " + tok
	return out
}

func withoutBearer(auth map[string]string, header string) map[string]string {
	out := map[string]string{}
	for k, v := range auth {
		if k == header {
			continue
		}
		out[k] = v
	}
	return out
}

func ok2xx(s int) bool { return s >= 200 && s < 300 }
