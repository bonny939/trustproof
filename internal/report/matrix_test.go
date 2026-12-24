package report

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
)

const (
	secretToken  = "literal-token-value"
	secretClient = "literal-client-secret"
	secretSign   = "literal-signing-key"
	secretPass   = "literal pass \"word"
)

// leaky checks sign-in strictly and then forgets to check ownership.
func leaky(t *testing.T) *httptest.Server {
	marks := map[string]string{"1001": "CANARY-ONE-AAAA", "2002": "CANARY-TWO-BBBB"}
	signedIn := func(r *http.Request, body string) bool {
		m := hmac.New(sha256.New, []byte(secretSign))
		fmt.Fprintf(m, "%s\n%s\n%s", r.Method, r.URL.RequestURI(), body)
		c, _ := r.Cookie("sid")
		return r.Header.Get("Authorization") == "Bearer "+secretToken || r.Header.Get("Authorization") == "Bearer issued-token" ||
			c != nil && c.Value == "issued-session" && r.Header.Get("X-CSRF-Token") == "issued-csrf" ||
			r.Header.Get("X-Signature") == hex.EncodeToString(m.Sum(nil))
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		switch r.URL.Path {
		case "/admin":
			return
		case "/token":
			if !strings.Contains(body, "client_secret="+secretClient) {
				w.WriteHeader(400)
				return
			}
			w.Write([]byte(`{"access_token":"issued-token"}`))
			return
		case "/login":
			var in map[string]string
			json.Unmarshal(raw, &in)
			if in["password"] != secretPass {
				w.WriteHeader(401)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "issued-session", HttpOnly: true})
			w.Write([]byte(`{"csrf":"issued-csrf"}`))
			return
		}
		if !signedIn(r, body) {
			w.WriteHeader(401)
			return
		}
		// The guarded route refuses, but a trailing slash slips past it.
		if strings.HasPrefix(r.URL.Path, "/guarded/") && !strings.HasSuffix(r.URL.Path, "/") && r.Header.Get("X-Tenant") != marks[r.URL.Path[len("/guarded/"):]] {
			w.WriteHeader(403)
			return
		}
		for id, m := range marks {
			if strings.Contains(r.URL.Path+body, id) {
				if strings.HasSuffix(r.URL.Path, "/graphql") {
					fmt.Fprintf(w, `{"data":{"inv":{"note":%q}}}`, m)
				} else {
					fmt.Fprintf(w, `{"note":%q}`, m)
				}
				return
			}
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(s.Close)
	return s
}

// Every kind of finding and sign-in must survive the whole journey: a written
// report, and a proof script that runs, finds the problem again and holds no
// credential.
func TestEveryFindingReachesTheReportAndReproduces(t *testing.T) {
	for _, tool := range []string{"bash", "curl", "jq", "openssl"} {
		if _, err := osexec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	const (
		header = `headers: { Authorization: "Bearer ` + secretToken + `" }`
		rest   = `http: { method: GET, path: "/inv/{id}" }`
	)
	login := `login: { path: /login, body: { email: "a@b.c", password: '` + secretPass + `' }, csrf_field: csrf }`
	env := []string{"TP_AL_AUTHORIZATION=" + secretToken, "TP_BO_AUTHORIZATION=" + secretToken}
	for name, c := range map[string]struct {
		auth, op, target, extra string
		env                     []string
		technique               string
	}{
		"rest":         {header, rest, "", "", env, ""},
		"graphql":      {header, `graphql: { query: "query($id: ID!){ inv(id:$id){ note } }", variables: { id: "{id}" } }`, `, graphql_url: "BASE/graphql"`, "", env, ""},
		"grpc":         {header, `grpc: { service: b.Inv, method: Get, message: { id: "{id}" } }`, "", "", env, ""},
		"segmentation": {header, rest, "", "reachability:\n  - { name: admin, url: \"BASE/admin\" }\n", env, "segmentation"},
		"cookie":       {login, rest, "", "", []string{"TP_AL_PASSWORD=" + secretPass, "TP_BO_PASSWORD=" + secretPass}, ""},
		"oauth":        {`auth: { oauth2: { token_url: "BASE/token", client_id: c, client_secret: ` + secretClient + ` } }`, rest, "", "", []string{"TP_AL_CLIENT_SECRET=" + secretClient, "TP_BO_CLIENT_SECRET=" + secretClient}, ""},
		"hmac":         {`auth: { hmac: { secret: ` + secretSign + ` } }`, rest, "", "", []string{"TP_AL_HMAC_SECRET=" + secretSign, "TP_BO_HMAC_SECRET=" + secretSign}, ""},
		"bypass":       {"BYPASS", `http: { method: GET, path: "/guarded/{id}" }`, "", "", env, "trailing-slash"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := leaky(t)
			al, bo := c.auth, c.auth
			if c.auth == "BYPASS" {
				al = `headers: { Authorization: "Bearer ` + secretToken + `", X-Tenant: "CANARY-ONE-AAAA" }`
				bo = `headers: { Authorization: "Bearer ` + secretToken + `", X-Tenant: "CANARY-TWO-BBBB" }`
				c.env = append(append([]string{}, c.env...), "TP_AL_X_TENANT=CANARY-ONE-AAAA", "TP_BO_X_TENANT=CANARY-TWO-BBBB")
			}
			src := strings.ReplaceAll(`
version: 1
app: a
environment: local
authorized_by: me
target: { base_url: "BASE", requests_per_second: 5000`+c.target+` }
identities:
  - { name: al, tenant: one, role: staff, `+al+` }
  - { name: bo, tenant: two, role: staff, `+bo+` }
records:
  - { name: r1, type: inv, tenant: one, owner: al, canary: CANARY-ONE-AAAA, fields: { id: "1001" } }
  - { name: r2, type: inv, tenant: two, owner: bo, canary: CANARY-TWO-BBBB, fields: { id: "2002" } }
operations:
  - { name: view, acts_on: inv, kind: read, `+c.op+` }
permissions:
  - { allow: [staff], to: [view], where: own }
`+c.extra, "BASE", srv.URL)
			p, err := policy.Parse([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			run, err := engine.Execute(context.Background(), p, engine.Options{Bypass: true})
			if err != nil {
				t.Fatal(err)
			}
			hit := false
			for _, x := range run.Tests {
				hit = hit || x.Verdict == engine.Violation && x.Technique == c.technique
			}
			if !hit {
				t.Fatal("the planted problem was not found; the test proves nothing")
			}
			dir := t.TempDir()
			d := Build(p, run, nil)
			if err := Write(dir, d, p, run, nil, nil); err != nil {
				t.Fatal(err)
			}
			files, _ := filepath.Glob(filepath.Join(dir, "*"))
			for _, f := range files {
				b, _ := os.ReadFile(f)
				for _, s := range []string{secretToken, secretClient, secretSign, secretPass, "literal pass", "issued-"} {
					if strings.Contains(string(b), s) {
						t.Errorf("%s contains the credential %q", filepath.Base(f), s)
					}
				}
			}
			script := filepath.Join(dir, ReproduceFile)
			if out, err := osexec.Command("bash", script).CombinedOutput(); err == nil || !strings.Contains(string(out), "first:") {
				t.Errorf("without credentials the script must say what to set:\n%s", out)
			}
			cmd := osexec.Command("bash", script)
			cmd.Env = append(os.Environ(), c.env...)
			out, _ := cmd.CombinedOutput()
			if n := strings.Count(string(out), "] REPRODUCED"); n != len(d.Findings) || cmd.ProcessState.ExitCode() != 1 {
				b, _ := os.ReadFile(script)
				t.Errorf("%d of %d findings reproduced, exit %d\n%s\n%s", n, len(d.Findings), cmd.ProcessState.ExitCode(), out, b)
			}
		})
	}
}
